package xfinject

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/LunFengChen/xfinject/internal/android"
	"github.com/LunFengChen/xfinject/internal/hide"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/procfs"
	"github.com/LunFengChen/xfinject/internal/spawn"
)

// Options describes one xfinject run.
type Options struct {
	PackageName     string
	ProcessName     string
	LibPaths        []string
	AppFiles        []AppFileSpec
	Debug           bool
	Logcat          bool
	LogTags         []string
	VmaHide         string
	ForceStop       bool
	WaitForLaunch   bool
	WaitTimeout     time.Duration
	AutostartSymbol string
	AutostartArg    string
}

// AppFileSpec describes an arbitrary device-side file that should be copied
// into the target app's normal files/ directory before the app process is
// launched.  This is intentionally generic; callers can use it for config,
// data, or any other payload companion file without teaching xfinject about a
// specific injected library.
type AppFileSpec struct {
	Source string
	Name   string
}

// stringSlice collects a repeatable string flag into an ordered slice, so
// `-lib a.so -lib b.so` yields ["a.so", "b.so"] in command-line order.
type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type appFileSlice []AppFileSpec

func (s *appFileSlice) String() string {
	parts := make([]string, 0, len(*s))
	for _, spec := range *s {
		if spec.Name != "" {
			parts = append(parts, spec.Source+":"+spec.Name)
		} else {
			parts = append(parts, spec.Source)
		}
	}
	return strings.Join(parts, ",")
}

func (s *appFileSlice) Set(v string) error {
	src := v
	name := ""
	if left, right, ok := strings.Cut(v, ":"); ok {
		src = left
		name = right
	}
	if src == "" {
		return fmt.Errorf("empty app-file source")
	}
	if name != "" && (name != filepath.Base(name) || strings.Contains(name, "/")) {
		return fmt.Errorf("app-file destination must be a file name, got %q", name)
	}
	*s = append(*s, AppFileSpec{Source: src, Name: name})
	return nil
}

func parseNamedSource(v string, flagName string) (AppFileSpec, error) {
	src := v
	name := ""
	if left, right, ok := strings.Cut(v, ":"); ok {
		src = left
		name = right
	}
	if src == "" {
		return AppFileSpec{}, fmt.Errorf("empty %s source", flagName)
	}
	if name != "" && (name != filepath.Base(name) || strings.Contains(name, "/")) {
		return AppFileSpec{}, fmt.Errorf("%s destination must be a file name, got %q", flagName, name)
	}
	return AppFileSpec{Source: src, Name: name}, nil
}

// InjectByPackage is the small library entry point used by wrappers/daemons.
// It injects libPaths into a freshly-started target package and returns the
// child pid that loaded the payloads.
func InjectByPackage(pkgName string, libPaths []string) (int, error) {
	return Run(Options{
		PackageName: pkgName,
		LibPaths:    libPaths,
		VmaHide:     "auto",
		ForceStop:   true,
	})
}

// Run executes one injection request. It is intentionally close to the original
// xfinject CLI flow, but reusable from xfinjectd or c-shared wrappers.
func Run(opts Options) (int, error) {
	if opts.PackageName == "" {
		return 0, fmt.Errorf("package name is required")
	}
	if len(opts.LibPaths) == 0 {
		return 0, fmt.Errorf("at least one payload library is required")
	}
	if opts.VmaHide == "" {
		opts.VmaHide = "auto"
	}
	if opts.Debug {
		if err := logx.SetLogLevel("debug"); err != nil {
			logx.L.Error("set log level", "error", err)
		}
	}
	hide.SetMode(opts.VmaHide)

	logx.L.Info("xfinject start", "package", opts.PackageName, "payloads", len(opts.LibPaths),
		"process_name", opts.ProcessName)
	apiLevel := android.GetAndroidAPILevel()
	logx.L.Debug("detected android api", "api", apiLevel)

	if opts.ForceStop && !opts.WaitForLaunch && procfs.AppProcessAlive(opts.PackageName) {
		logx.L.Debug("force-stop", "package", opts.PackageName)
		if err := android.ForceStopApp(opts.PackageName); err != nil {
			logx.L.Warn("force-stop failed", "package", opts.PackageName, "error", err)
		}
		if !procfs.WaitForAppGone(opts.PackageName, 2*time.Second) {
			logx.L.Warn("app still alive after force-stop", "package", opts.PackageName)
		}
	}

	zygotePid, err := procfs.FindProcessPid("zygote64")
	if err != nil {
		return 0, fmt.Errorf("zygote64 not found: %w", err)
	}
	logx.L.Info("zygote located", "zygote_pid", zygotePid)

	mainActivity := ""
	if !opts.WaitForLaunch {
		var err error
		mainActivity, err = android.ResolveMainActivity(opts.PackageName)
		if err != nil {
			logx.L.Warn("resolve activity failed", "package", opts.PackageName, "error", err)
			mainActivity = fmt.Sprintf("%s/.MainActivity", opts.PackageName)
		} else {
			logx.L.Debug("resolved activity", "package", opts.PackageName, "activity", mainActivity)
		}
	}

	stagedPaths := make([]string, 0, len(opts.LibPaths))
	cleanupStaged := func() {
		for _, p := range stagedPaths {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				logx.L.Debug("staged payload cleanup failed", "path", p, "error", err)
			}
		}
	}

	for i, appFile := range opts.AppFiles {
		staged, err := stageAppFileCopy(opts.PackageName, appFile)
		if err != nil {
			cleanupStaged()
			return 0, fmt.Errorf("stage app file %d %q: %w", i, appFile.Source, err)
		}
		logx.L.Info("app file staged", "index", i, "path", staged)
	}

	for i, libPath := range opts.LibPaths {
		stagedPath, err := stagePayloadCopy(opts.PackageName, libPath)
		if err != nil {
			cleanupStaged()
			return 0, fmt.Errorf("stage payload %d %q: %w", i, libPath, err)
		}
		logx.L.Debug("payload staged", "index", i, "path", stagedPath)
		stagedPaths = append(stagedPaths, stagedPath)
	}

	childPid, err := spawn.Run(opts.PackageName, stagedPaths, zygotePid, mainActivity, apiLevel, !opts.WaitForLaunch, opts.WaitTimeout, opts.AutostartSymbol, opts.AutostartArg, opts.ProcessName)
	if err != nil {
		cleanupStaged()
		return childPid, err
	}

	if (opts.Logcat || len(opts.LogTags) > 0) && childPid > 0 {
		streamLogcat(opts.PackageName, childPid, opts.LogTags)
	}
	return childPid, nil
}

// RunCLI keeps the original command-line UX while allowing the implementation
// to live in package xfinject.
func RunCLI(args []string) int {
	fs := flag.NewFlagSet("xfinjectd", flag.ContinueOnError)
	pkgName := fs.String("pkg", "", "target package name (e.g. com.example.app)")
	processName := fs.String("process-name", "", "zygote-path selector: exact cmdline argv0, including pkg:subprocess")
	var libPaths stringSlice
	var appFiles appFileSlice
	fs.Var(&libPaths, "lib", "path to native library to inject (repeatable; injected in order); optional /path/src:dest_name keeps a stable staged file name")
	fs.Var(&appFiles, "app-file", "copy device-side file into target files/ before launch; format /path/src[:dest_name] (repeatable)")
	debug := fs.Bool("debug", false, "enable debug logging")
	logFile := fs.String("log-file", "", "append plain-text logs to this file while retaining terminal output")
	logcat := fs.Bool("logcat", false, "stream logcat for the injected child after dlopen")
	var logTags stringSlice
	fs.Var(&logTags, "logtag", "stream logcat filtered to this tag (raw format; repeatable); implies -logcat")
	vmaHide := fs.String("vma-hide", "auto", "xfqtrace-hide KPM use: auto (on iff xfqtrace-hide KPM is loaded) | always | never")
	autostartSymbol := fs.String("autostart-symbol", "", "optional payload symbol to call after dlopen(handle), before unlink")
	autostartArg := fs.String("autostart-arg", "", "optional string argument passed to -autostart-symbol")
	requestPath := fs.String("request", "", "JSON injection request file (service-mode skeleton)")
	allowlistPath := fs.String("allowlist", DefaultAllowlistPath, "payload allowlist JSON path used with -request")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	defer logx.Flush()
	if *logFile != "" {
		closer, err := logx.SetLogFile(*logFile)
		if err != nil {
			logx.L.Error("open log file failed", "path", *logFile, "error", err)
			return 1
		}
		defer closer.Close()
	}
	if *requestPath != "" {
		data, err := os.ReadFile(*requestPath)
		if err != nil {
			logx.L.Error("read request failed", "path", *requestPath, "error", err)
			return 1
		}
		allow, err := LoadAllowlist(*allowlistPath)
		if err != nil {
			logx.L.Error("load allowlist failed", "path", *allowlistPath, "error", err)
			return 1
		}
		result, err := RunRequestJSON(data, allow)
		if err != nil {
			logx.L.Error("request injection failed", "path", *requestPath, "error", err)
			return 1
		}
		logx.L.Info("request injection complete", "child_pid", result.ChildPID, "backend", result.Backend, "payloads", len(result.Payloads), "kpm", result.KPM)
		return 0
	}
	if *pkgName == "" || len(libPaths) == 0 {
		fs.Usage()
		return 2
	}
	_, err := Run(Options{
		PackageName:     *pkgName,
		ProcessName:     *processName,
		LibPaths:        []string(libPaths),
		AppFiles:        []AppFileSpec(appFiles),
		Debug:           *debug,
		Logcat:          *logcat,
		LogTags:         []string(logTags),
		VmaHide:         *vmaHide,
		ForceStop:       true,
		AutostartSymbol: *autostartSymbol,
		AutostartArg:    *autostartArg,
	})
	if err != nil {
		logx.L.Error("injection failed", "error", err)
		return 1
	}
	return 0
}

// streamLogcat tails logcat for the freshly injected child and blocks until one
// of three things ends it: the child process exits, the operator interrupts
// (Ctrl-C / SIGTERM), or logcat itself dies. `logcat --pid` does NOT stop when
// the pid dies, so a /proc liveness poll cancels the stream when the child is
// gone — otherwise the tool would hang on a dead app. On return — for any reason
// — it stops the target (if still alive), binding the app's lifetime to the
// tool's. When tags is non-empty the stream is raw-format output filtered to
// those log tags (logcat's `-s tag...` filterspec — exact-tag, not regex);
// either way it is scoped to childPid.
func streamLogcat(pkgName string, childPid int, tags []string) {
	args := []string{"-v", "brief", fmt.Sprintf("--pid=%d", childPid)}
	if len(tags) > 0 {
		// `-s` silences the default filter, then each tag is whitelisted as its
		// own filterspec argument, so `-s A B` prints only tags A and B.
		args[1] = "raw"
		args = append(args, "-s")
		args = append(args, tags...)
		logx.L.Info("streaming logcat", "tags", strings.Join(tags, ","), "child_pid", childPid)
	} else {
		logx.L.Info("streaming logcat", "child_pid", childPid)
	}

	// Cancelling ctx kills the logcat process; both the child-death watcher and
	// the signal handler use it to stop the stream.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(ctx, "logcat", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	// Own process group so a terminal Ctrl-C is delivered to us, not straight to
	// logcat — we catch it, stop the stream, and tear the target down ourselves.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// However we leave, stop the injected target if it is still alive.
	defer stopChild(pkgName, childPid)

	if err := cmd.Start(); err != nil {
		logx.L.Warn("logcat start failed", "error", err)
		return
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

	// Watch the child and the operator. Pairing the pid with its start time
	// avoids a pid-reuse false "alive" if the kernel recycles the pid mid-poll.
	startTime, haveStartTime := procfs.ProcStartTime(childPid)
	reason := make(chan string, 1)
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sigs:
				reason <- "interrupted"
				cancel()
				return
			case <-ticker.C:
				var gone bool
				if haveStartTime {
					cur, ok := procfs.ProcStartTime(childPid)
					gone = !ok || cur != startTime
				} else {
					gone = !procfs.IsProcessAlive(childPid)
				}
				if gone {
					reason <- "child-exited"
					cancel()
					return
				}
			}
		}
	}()

	_ = cmd.Wait()
	select {
	case r := <-reason:
		if r == "interrupted" {
			logx.L.Info("interrupted, stopping logcat", "child_pid", childPid)
		} else {
			logx.L.Info("child exited, stopping logcat", "child_pid", childPid)
		}
	default:
		logx.L.Info("logcat exited", "child_pid", childPid)
	}
}

// stopChild binds the injected target's lifetime to the tool's: on exit in
// -logcat / -logtag mode it kills the spawned pid and force-stops the package so
// no sibling processes linger. It no-ops quietly when the app has already exited
// on its own (the common case when the stream ended because the child died).
func stopChild(pkgName string, childPid int) {
	if childPid > 0 && procfs.IsProcessAlive(childPid) {
		if err := syscall.Kill(childPid, syscall.SIGKILL); err != nil {
			logx.L.Debug("kill child failed", "child_pid", childPid, "error", err)
		}
	}
	if procfs.AppProcessAlive(pkgName) {
		if err := android.ForceStopApp(pkgName); err != nil {
			logx.L.Warn("force-stop on exit failed", "package", pkgName, "error", err)
		}
		logx.L.Info("stopped target on exit", "package", pkgName)
	}
}

// writeIntoAppSandbox writes data under the target app's normal files/ dir
// first, because that is the closest match to real app-owned state and gives
// the child process the right DAC + SELinux expectations for open()/dlopen().
// We keep the older app-root and /data/local/tmp locations only as fallbacks for
// unusual packages/devices, and log which path was selected.
func writeIntoAppSandbox(pkgName, name string, data []byte, perm os.FileMode, uid int) (string, error) {
	dirs := []string{
		fmt.Sprintf("/data/user/0/%s/files", pkgName),
		fmt.Sprintf("/data/data/%s/files", pkgName),
		fmt.Sprintf("/data/data/%s", pkgName),
		"/data/local/tmp",
	}
	for _, dir := range dirs {
		dst := filepath.Join(dir, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			logx.L.Debug("mkdir failed", "path", dir, "error", err)
			continue
		}
		if uid > 0 {
			if err := syscall.Chown(dir, uid, -1); err != nil {
				logx.L.Debug("chown dir failed", "path", dir, "uid", uid, "error", err)
			}
		}
		if err := restoreconPath(dir); err != nil {
			logx.L.Debug("restorecon dir failed", "path", dir, "error", err)
		}
		if err := os.WriteFile(dst, data, perm); err != nil {
			logx.L.Debug("write failed", "path", dst, "error", err)
			continue
		}
		if uid > 0 {
			if err := syscall.Chown(dst, uid, -1); err != nil {
				logx.L.Debug("chown failed", "path", dst, "uid", uid, "error", err)
			}
		}
		if err := os.Chmod(dst, perm); err != nil {
			logx.L.Debug("chmod failed", "path", dst, "perm", perm, "error", err)
		}
		if err := restoreconPath(dst); err != nil {
			logx.L.Debug("restorecon failed", "path", dst, "error", err)
		}
		logx.L.Debug("sandbox file written", "path", dst)
		return dst, nil
	}
	return "", fmt.Errorf("all staging directories failed for %s", name)
}

func restoreconPath(path string) error {
	if _, err := os.Stat("/system/bin/restorecon"); err == nil {
		return exec.Command("/system/bin/restorecon", path).Run()
	}
	return exec.Command("restorecon", path).Run()
}

// randomChromiumName returns an innocuous chromium-cache-style file name with
// a fresh 64-bit random suffix.  Used for both the persistent payload copy and
// the transient stage file so they blend with normal webview artifacts.
func randomChromiumName() (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("random name: %w", err)
	}
	return fmt.Sprintf(".org.chromium.%s.tmp", hex.EncodeToString(rnd[:])), nil
}

// stagePayloadCopy copies the user-supplied payload into the app sandbox so
// the stage's dlopen() inside the child can open it cleanly.  Only the COPY is
// ever referenced; the user's source file is never touched.  By default the
// staged name is randomized; callers that need a paired sidecar file (for
// example Frida Gadget's libfoo.so + libfoo.config.so convention) may pass
// /path/src.so:libfoo.so to keep the staged basename stable.
func stagePayloadCopy(pkgName string, srcPath string) (string, error) {
	spec, err := parseNamedSource(srcPath, "lib")
	if err != nil {
		return "", err
	}
	payload, err := os.ReadFile(spec.Source)
	if err != nil {
		return "", fmt.Errorf("read source payload %q: %w", spec.Source, err)
	}
	name := spec.Name
	if name == "" {
		name, err = randomChromiumName()
		if err != nil {
			return "", err
		}
	}
	return writeIntoAppSandbox(pkgName, name, payload, 0644, android.GetAppUID(pkgName))
}

func stageAppFileCopy(pkgName string, spec AppFileSpec) (string, error) {
	if spec.Source == "" {
		return "", fmt.Errorf("empty source")
	}
	data, err := os.ReadFile(spec.Source)
	if err != nil {
		return "", fmt.Errorf("read source file %q: %w", spec.Source, err)
	}
	name := spec.Name
	if name == "" {
		name = filepath.Base(spec.Source)
	}
	if name == "." || name == "/" || name != filepath.Base(name) {
		return "", fmt.Errorf("invalid destination name %q", name)
	}
	return writeIntoAppSandbox(pkgName, name, data, 0600, android.GetAppUID(pkgName))
}
