package logx

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/log"
	"github.com/muesli/termenv"
)

var L *log.Logger

var ansiSGR = regexp.MustCompile(`\x1b\[[0-9;]*m`)

const asyncLogQueue = 4096

// asyncWriter copies formatted log lines onto a background writer so the
// injector hot path is not blocked by adb/stdio or app-sandbox file I/O.
type asyncWriter struct {
	ch     chan []byte
	done   chan struct{}
	closed bool
	mu     sync.Mutex
}

func newAsyncWriter(w io.Writer) *asyncWriter {
	a := &asyncWriter{
		ch:   make(chan []byte, asyncLogQueue),
		done: make(chan struct{}),
	}
	go func() {
		defer close(a.done)
		for p := range a.ch {
			_, _ = w.Write(p)
		}
	}()
	return a
}

func (a *asyncWriter) Write(p []byte) (int, error) {
	buf := make([]byte, len(p))
	copy(buf, p)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return len(p), nil
	}
	select {
	case a.ch <- buf:
	default:
		// Drop the oldest queued line so a debug flood cannot stall cloak.
		select {
		case <-a.ch:
		default:
		}
		select {
		case a.ch <- buf:
		default:
		}
	}
	return len(p), nil
}

func (a *asyncWriter) Close() error {
	a.mu.Lock()
	if !a.closed {
		a.closed = true
		close(a.ch)
	}
	a.mu.Unlock()
	<-a.done
	return nil
}

type plainLogWriter struct {
	w io.Writer
}

func (w plainLogWriter) Write(p []byte) (int, error) {
	clean := ansiSGR.ReplaceAllString(string(p), "")
	stamp := time.Now().Format("2006-01-02 15:04:05.000")
	var out strings.Builder
	for len(clean) > 0 {
		line := clean
		if i := strings.IndexByte(clean, '\n'); i >= 0 {
			line, clean = clean[:i+1], clean[i+1:]
		} else {
			clean = ""
		}
		if strings.TrimSpace(line) == "" {
			out.WriteString(line)
		} else {
			out.WriteString(stamp)
			out.WriteByte(' ')
			out.WriteString(line)
		}
	}
	_, err := io.WriteString(w.w, out.String())
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

type logOutputs struct {
	stdout *asyncWriter
	file   *asyncWriter
	closer io.Closer
}

func (o *logOutputs) Close() error {
	var err error
	if o.file != nil {
		err = o.file.Close()
		o.file = nil
	}
	if o.closer != nil {
		if cerr := o.closer.Close(); err == nil {
			err = cerr
		}
		o.closer = nil
	}
	return err
}

// Flush drains queued log lines and closes async writers. Call it before
// process exit so a debug flood still lands after injection finishes.
func Flush() {
	if currentOutputs == nil {
		return
	}
	_ = currentOutputs.Close()
	if currentOutputs.stdout != nil {
		_ = currentOutputs.stdout.Close()
		currentOutputs.stdout = nil
	}
	currentOutputs = nil
	L.SetOutput(os.Stdout)
}

var currentOutputs *logOutputs

func attachAsyncStdout() *asyncWriter {
	if currentOutputs != nil && currentOutputs.stdout != nil {
		return currentOutputs.stdout
	}
	stdout := newAsyncWriter(os.Stdout)
	currentOutputs = &logOutputs{stdout: stdout}
	return stdout
}

// SetLogFile appends logger output to path while retaining terminal output. The
// file receives plain text without terminal color escape sequences. The caller
// owns the returned closer and should close it after the run completes; Close
// drains the async queue first so the last lines land on disk.
func SetLogFile(path string) (io.Closer, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("log file path is empty")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}
	stdout := attachAsyncStdout()
	fileW := newAsyncWriter(plainLogWriter{w: f})
	outs := &logOutputs{stdout: stdout, file: fileW, closer: f}
	currentOutputs = outs
	L.SetOutput(io.MultiWriter(stdout, fileW))
	L.Info("file logging enabled", "path", path)
	return outs, nil
}

// Catppuccin Mocha palette
const (
	colOverlay0 = "#6c7086" // debug level, keys
	colSapphire = "#74c7ec" // info level
	colYellow   = "#f9e2af" // warn level, paths
	colRed      = "#f38ba8" // error level, errors
	colPeach    = "#fab387" // hex / addresses
	colMauve    = "#cba6f7" // counts, pids
	colBlue     = "#89b4fa" // types, modes, flags
	colGreen    = "#a6e3a1" // names, symbols, packages
	colLavender = "#b4befe" // default values
	colText     = "#cdd6f4" // message text
)

func init() {
	lipgloss.SetColorProfile(termenv.TrueColor)

	styles := log.DefaultStyles()
	styles.Levels[log.DebugLevel] = lipgloss.NewStyle().SetString("[?]").Foreground(lipgloss.Color(colOverlay0))
	styles.Levels[log.InfoLevel] = lipgloss.NewStyle().SetString("[+]").Foreground(lipgloss.Color(colSapphire))
	styles.Levels[log.WarnLevel] = lipgloss.NewStyle().SetString("[!]").Foreground(lipgloss.Color(colYellow))
	styles.Levels[log.ErrorLevel] = lipgloss.NewStyle().SetString("[x]").Foreground(lipgloss.Color(colRed))
	styles.Message = lipgloss.NewStyle().Foreground(lipgloss.Color(colText))
	styles.Key = lipgloss.NewStyle().Foreground(lipgloss.Color(colOverlay0))
	styles.Value = lipgloss.NewStyle().Foreground(lipgloss.Color(colLavender))

	// Addresses / hex values rendered as 0x%x.
	hexStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colPeach)).
		Transform(func(s string) string {
			if n, err := strconv.ParseUint(s, 0, 64); err == nil {
				return "0x" + strconv.FormatUint(n, 16)
			}
			return s
		})
	for _, k := range []string{
		"addr", "base", "end", "handle", "mailbox", "mailbox_off", "offset", "slot", "start", "stage_base", "stage_end", "value",
	} {
		styles.Values[k] = hexStyle
	}

	// Numeric counts / pids.
	numStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colMauve))
	for _, k := range []string{
		"api", "candidates", "child_pid", "count", "elapsed_ms", "index", "iterations", "payloads", "pid", "size", "timeout_ms", "uid", "zygote_pid",
	} {
		styles.Values[k] = numStyle
	}

	// Names / symbols / packages.
	symStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colGreen))
	for _, k := range []string{
		"activity", "lib", "package", "symbol", "tag", "tags",
	} {
		styles.Values[k] = symStyle
	}

	// Paths / files.
	pathStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colYellow))
	for _, k := range []string{
		"path", "payload",
	} {
		styles.Values[k] = pathStyle
	}

	// Types / modes / flags (bold blue).
	typeStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colBlue)).Bold(true)
	for _, k := range []string{
		"flags", "level", "mode", "perms", "type",
	} {
		styles.Values[k] = typeStyle
	}

	// Errors.
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color(colRed))
	for _, k := range []string{"error", "reason"} {
		styles.Values[k] = errStyle
	}

	L = log.NewWithOptions(os.Stdout, log.Options{
		ReportTimestamp: false,
		ReportCaller:    false,
	})
	L.SetStyles(styles)
	L.SetColorProfile(termenv.TrueColor)
	L.SetLevel(log.InfoLevel)
	L.SetOutput(attachAsyncStdout())
}

// SetLogLevel maps a string ("debug" | "info" | "warn" | "error") to the
// underlying log level. Empty string keeps the default (info).
func SetLogLevel(level string) error {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "":
		return nil
	case "debug":
		L.SetLevel(log.DebugLevel)
	case "info":
		L.SetLevel(log.InfoLevel)
	case "warn", "warning":
		L.SetLevel(log.WarnLevel)
	case "error":
		L.SetLevel(log.ErrorLevel)
	default:
		return fmt.Errorf("unknown log level: %s", level)
	}
	return nil
}
