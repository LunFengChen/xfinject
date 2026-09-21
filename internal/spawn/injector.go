package spawn

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/LunFengChen/xfinject/internal/android"
	"github.com/LunFengChen/xfinject/internal/hide"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/procfs"
)

const (
	DetectTimeout    = 20 * time.Second
	DlopenTimeout    = 10 * time.Second
	StageDoneTimeout = 1 * time.Second
	PollInterval     = 2 * time.Millisecond
)

func uint32Bytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func uint64Bytes(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func stageCodeMappedFromPath(ranges []procfs.MapRange, stageCodeAddr uint64) bool {
	if stageCodeAddr == 0 {
		return false
	}
	for _, r := range ranges {
		if stageCodeAddr < r.Start || stageCodeAddr >= r.End {
			continue
		}
		if !strings.Contains(r.Perms, "x") {
			continue
		}
		return strings.Contains(r.Path, "libandroid_runtime.so")
	}
	return false
}

type installedTrap struct {
	zygotePid      int
	trapAddr       uint64
	codeAddr       uint64
	trapPatchSize  int
	codePatchSize  int
	trapOrigBackup []byte
	codeOrigBackup []byte
	trapPatch      []byte
	trapSymbol     string
	codeSymbol     string
	trapSymbolSize uint64
	prevChildren   map[int]bool
	restored       bool
}

type acceptedChild struct {
	pid       int
	mailbox   uint64
	stageCode uint64
}

// Run patches setArgV0 with a 4-byte B into a startVm cave, waits for
// the matching zygote child, then gates each payload through the mailbox.
func Run(pkgName string, libPaths []string, zygotePid int, mainActivity string, apiLevel int, launchActivity bool, waitTimeout time.Duration, autostartSymbol, autostartArg string, processName string) (int, error) {
	startedAt := time.Now()
	logx.L.Debug("injector start", "package", pkgName, "api", apiLevel)

	targetUID := android.GetAppUID(pkgName)
	if targetUID <= 0 {
		return 0, fmt.Errorf("resolve uid for %s", pkgName)
	}
	logx.L.Debug("resolved app uid", "package", pkgName, "uid", targetUID)

	// Clear any stale per-UID entries from a previous injection into this app.
	// This is intentionally forced even when the current run has --vma-hide=never:
	// KPM state is kernel-global and may outlive the previous xfinject process,
	// so an old xfqtrace-hide entry can hide the newly-created stage mapping from
	// /proc/<pid>/maps before this run has opted into hiding anything.
	if err := hide.ClearUID(targetUID, true); err != nil {
		logx.L.Debug("clear stale vma_hide", "uid", targetUID, "error", err)
	} else {
		logx.L.Debug("cleared stale vma_hide", "uid", targetUID)
	}

	trap, err := installTrap(zygotePid, libPaths, autostartSymbol, autostartArg)
	if err != nil {
		return 0, err
	}
	defer trap.restore()

	if launchActivity {
		// --activity-clear-task forces a cold respawn even if a stale task record
		// exists (e.g. from a prior force-stop or failed injection), so zygote
		// always forks a fresh child for our trap to catch.
		if err := android.LaunchPackage(pkgName, mainActivity); err != nil {
			return 0, fmt.Errorf("launch %s: %w", pkgName, err)
		}
	} else {
		logx.L.Info("waiting for natural app launch", "package", pkgName)
	}

	child, err := waitAcceptedChild(trap, pkgName, processName, targetUID, waitTimeout)
	if err != nil {
		return child.pid, err
	}
	return cloakChild(trap, child, pkgName, libPaths, targetUID, apiLevel, startedAt)
}
