package android

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// ForceStopApp invokes `am force-stop <pkg>` to terminate any running app instance.
func ForceStopApp(pkgName string) error {
	return exec.Command("am", "force-stop", pkgName).Run()
}

// ResolveMainActivity returns the canonical launcher activity for a package
// (component spec `pkg/.Activity`). Tries `cmd package resolve-activity` first,
// falls back to `pm dump` parsing.
func ResolveMainActivity(pkgName string) (string, error) {
	if out, err := exec.Command("cmd", "package", "resolve-activity", "--brief", "--user", "0", pkgName).Output(); err == nil {
		lines := strings.Split(string(out), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" || !strings.Contains(line, "/") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.Contains(fields[0], "/") {
				return fields[0], nil
			}
		}
	}

	if out, err := exec.Command("cmd", "package", "resolve-activity", "--user", "0", pkgName).Output(); err == nil {
		activityName := ""
		activityPackage := ""
		for _, line := range strings.Split(string(out), "\n") {
			if _, after, ok := strings.Cut(line, "component="); ok {
				if rest := strings.Fields(after); len(rest) > 0 {
					return rest[0], nil
				}
			}
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "name="); ok {
				activityName = strings.TrimSpace(v)
				continue
			}
			if v, ok := strings.CutPrefix(line, "packageName="); ok {
				activityPackage = strings.TrimSpace(v)
				continue
			}
		}
		if activityName != "" {
			if activityPackage == "" {
				activityPackage = pkgName
			}
			if strings.HasPrefix(activityName, ".") {
				return activityPackage + "/" + activityName, nil
			}
			return activityPackage + "/" + activityName, nil
		}
	}

	out, err := exec.Command("pm", "dump", pkgName).CombinedOutput()
	if err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	foundMain := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "android.intent.action.MAIN:") {
			foundMain = true
			continue
		}
		if foundMain && strings.Contains(line, pkgName) {
			for _, f := range strings.Fields(line) {
				if strings.Contains(f, "/") {
					return f, nil
				}
			}
		}
	}
	return "", fmt.Errorf("could not find main activity for %s", pkgName)
}

// LaunchPackage starts the target app in the most stable way available.
//
// Preference order:
//  1. explicit launcher component, when we resolved one;
//  2. generic launcher intent for the package;
//  3. monkey fallback, which tends to work even when resolve-activity is
//     blocked or the launcher alias is unusual.
func LaunchPackage(pkgName, mainActivity string) error {
	if mainActivity != "" {
		if err := exec.Command("am", "start", "--activity-clear-task", "-n", mainActivity).Run(); err == nil {
			return nil
		}
	}
	if err := exec.Command(
		"am",
		"start",
		"--activity-clear-task",
		"-a", "android.intent.action.MAIN",
		"-c", "android.intent.category.LAUNCHER",
		"-p", pkgName,
	).Run(); err == nil {
		return nil
	}
	return exec.Command(
		"monkey",
		"-p", pkgName,
		"-c", "android.intent.category.LAUNCHER",
		"1",
	).Run()
}

// GetAppUID returns the uid that owns /data/data/<pkg>. Zero on failure.
func GetAppUID(pkgName string) int {
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/data/data/%s", pkgName), &st); err == nil && st.Uid > 0 {
		return int(st.Uid)
	}
	if err := syscall.Stat(fmt.Sprintf("/data/user/0/%s", pkgName), &st); err == nil && st.Uid > 0 {
		return int(st.Uid)
	}

	out, err := exec.Command("cmd", "package", "list", "packages", "-U", pkgName).Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "package:"+pkgName+" ") {
			continue
		}
		for _, field := range strings.Fields(line) {
			if uidText, ok := strings.CutPrefix(field, "uid:"); ok {
				uid, err := strconv.Atoi(uidText)
				if err == nil && uid > 0 {
					return uid
				}
			}
		}
	}
	return 0
}

var cachedAPILevel int

// GetAndroidAPILevel reads ro.build.version.sdk straight from /system/build.prop.
// Cached on first call; falls back to a reasonable default if the prop is
// unreadable or malformed.
func GetAndroidAPILevel() int {
	if cachedAPILevel != 0 {
		return cachedAPILevel
	}
	const (
		fallback = 33
		key      = "ro.build.version.sdk="
	)
	data, err := os.ReadFile("/system/build.prop")
	if err != nil {
		cachedAPILevel = fallback
		return fallback
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, key); ok {
			if lvl, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && lvl > 0 {
				cachedAPILevel = lvl
				return lvl
			}
		}
	}
	cachedAPILevel = fallback
	return fallback
}
