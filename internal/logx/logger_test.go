package logx

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type slowWriter struct {
	mu      sync.Mutex
	writes  int
	blocked chan struct{}
	release chan struct{}
	buf     bytes.Buffer
}

func (w *slowWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	first := w.writes == 1
	w.mu.Unlock()
	if first {
		close(w.blocked)
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestAsyncWriterDoesNotBlockOnSlowSink(t *testing.T) {
	sink := &slowWriter{
		blocked: make(chan struct{}),
		release: make(chan struct{}),
	}
	w := newAsyncWriter(sink)
	started := time.Now()
	if _, err := w.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	<-sink.blocked
	if _, err := w.Write([]byte("second\n")); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > 50*time.Millisecond {
		t.Fatalf("async write blocked for %s", time.Since(started))
	}
	close(sink.release)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := sink.buf.String()
	if !strings.Contains(got, "first") || !strings.Contains(got, "second") {
		t.Fatalf("drained log missing lines: %q", got)
	}
}

func TestSetLogFileDrainsOnClose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "xfinject.log")
	closer, err := SetLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	L.Info("async file line", "path", path)
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	L.SetOutput(attachAsyncStdout())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "file logging enabled") {
		t.Fatalf("missing enable line: %q", text)
	}
	if !strings.Contains(text, "async file line") {
		t.Fatalf("missing drained line: %q", text)
	}
}

func TestPlainLogWriterStripsANSI(t *testing.T) {
	var buf bytes.Buffer
	w := plainLogWriter{w: &buf}
	if _, err := w.Write([]byte("\x1b[31mred\x1b[0m\n")); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if strings.Contains(got, "\x1b") {
		t.Fatalf("ansi leaked: %q", got)
	}
	if !strings.Contains(got, "red") {
		t.Fatalf("plain text missing: %q", got)
	}
}

var _ io.Writer = (*slowWriter)(nil)
