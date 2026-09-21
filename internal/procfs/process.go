package procfs

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/LunFengChen/xfinject/internal/logx"
)

// ppidOf returns the parent pid from /proc/<pid>/stat. The comm field is
// (...)-quoted and may itself contain spaces or parens, so PPid is the second
// whitespace field after the LAST ')'.
func ppidOf(pid int) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	i := bytes.LastIndexByte(data, ')')
	if i < 0 || i+2 >= len(data) {
		return 0, false
	}
	fields := bytes.Fields(data[i+1:])
	if len(fields) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(string(fields[1]))
	if err != nil {
		return 0, false
	}
	return ppid, true
}

// ProcStartTime returns the process start time (jiffies since boot) from
// /proc/<pid>/stat field 22. Like ppidOf, it parses from the LAST ')' so a
// comm containing spaces/parens can't shift the field offsets. Pairing the
// start time with the pid distinguishes the original process from a different
// one the kernel may have assigned the same pid after it exited — so a liveness
// poll can't be fooled by pid reuse.
func ProcStartTime(pid int) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	i := bytes.LastIndexByte(data, ')')
	if i < 0 || i+2 >= len(data) {
		return 0, false
	}
	fields := bytes.Fields(data[i+1:])
	if len(fields) < 20 {
		return 0, false
	}
	startTime, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		return 0, false
	}
	return startTime, true
}

func CmdlineArgv0(pid int) (string, error) {
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return "", err
	}
	argv0, _, _ := bytes.Cut(cmdline, []byte{0})
	return string(argv0), nil
}

func StatusUID(pid int) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, false
		}
		var uid int
		if _, err := fmt.Sscanf(fields[1], "%d", &uid); err != nil {
			return 0, false
		}
		return uid, true
	}
	return 0, false
}

// FindProcessPid scans /proc for the canonical top-level process whose
// cmdline argv[0] equals processName EXACTLY and whose parent is init
// (PPid == 1).
//
// argv[0], NOT comm, is the discriminator: the zygote is app_process, so its
// /proc/<pid>/comm is "main" — shared by zygote64, the 32-bit zygote, and every
// freshly forked app. The "zygote64" / "zygote" name only appears in cmdline
// (set via setArgV0). So:
//   - Exact argv[0] match keeps zygote64 distinct from the 32-bit `zygote`,
//     `webview_zygote`, etc. They fork different-ABI children; trapping the
//     wrong one means our arm64 target never hits the trap and detection times
//     out.
//   - PPid == 1 rejects a child that zygote64 just forked but hasn't yet
//     renamed (it transiently still shows argv[0]=="zygote64"); only the real
//     zygote is parented to init.
func FindProcessPid(processName string) (int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	for _, f := range entries {
		if !f.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(f.Name())
		if err != nil {
			continue
		}
		argv0, err := CmdlineArgv0(pid)
		if err != nil {
			continue
		}
		if argv0 != processName {
			continue
		}
		ppid, ok := ppidOf(pid)
		if !ok {
			continue
		}
		if ppid != 1 {
			logx.L.Debug("skip non-init process with matching argv0",
				"name", processName, "pid", pid, "ppid", ppid)
			continue
		}
		return pid, nil
	}
	return 0, fmt.Errorf("process %s not found (no cmdline argv0=%q child of init)", processName, processName)
}

// ChildrenOf returns the live child pids of parentPid by scanning /proc
// and parsing each process's stat file for its PPid field.
func ChildrenOf(parentPid int) map[int]bool {
	result := make(map[int]bool)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ppid, ok := ppidOf(pid); ok && ppid == parentPid {
			result[pid] = true
		}
	}
	return result
}

// IsProcessAlive returns true if /proc/<pid> exists.
func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

// AppProcessAlive returns true iff any process's cmdline starts with pkgName
// (followed by NUL for the main process or ':' for app sub-processes like
// pkg:webview).
func AppProcessAlive(pkgName string) bool {
	needle := []byte(pkgName)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%s/cmdline", e.Name()))
		if err != nil || !bytes.HasPrefix(cmdline, needle) {
			continue
		}
		if len(cmdline) == len(needle) {
			return true
		}
		switch cmdline[len(needle)] {
		case 0, ':':
			return true
		}
	}
	return false
}

// WaitForAppGone polls until no process for pkgName remains, or timeout
// elapses. Returns true if the app exited, false on timeout.
func WaitForAppGone(pkgName string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	const interval = 10 * time.Millisecond
	for {
		if !AppProcessAlive(pkgName) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(interval)
	}
}

func SameAndroidDataPath(a, b string) bool {
	if a == b {
		return true
	}
	normalize := func(s string) string {
		if rest, ok := strings.CutPrefix(s, "/data/user/0/"); ok {
			return "/data/data/" + rest
		}
		return s
	}
	return normalize(a) == normalize(b)
}

func IsAnonymousMapPath(path string) bool {
	return path == "" || strings.HasPrefix(path, "[anon:") || strings.HasPrefix(path, "[anon_shmem:")
}
