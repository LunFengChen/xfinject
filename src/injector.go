package xfinject

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Bounded waits for the cross-process handshake.  Every loop in RunInjector
// uses a deadline + short-poll pattern (never a blanket time.Sleep), so these
// values are upper bounds on legit waiting time — the typical successful
// injection completes the whole chain in 200–400 ms.
const (
	// detectTimeout caps how long we wait for our trap to fire in the target
	// child AND for the stage to announce itself via the mailbox.  These were
	// previously two separate timeouts (child-fork wait + stage-mailbox wait),
	// but the loops were merged into one self-identifying scan (matching by the
	// stage's own getpid() in the mailbox), so a single deadline is honest.
	detectTimeout = 20 * time.Second
	// dlopenTimeout: per-payload cap on how long we wait for the stage's
	// __loader_dlopen of one payload to complete after we open its gate.
	dlopenTimeout = 10 * time.Second
	// stageDoneTimeout: time we'll wait for the stage to write its final
	// status=3 (about-to-RET) marker so we know stage code is no longer
	// executing before we tear down the soinfo / hide the VMAs.
	stageDoneTimeout = 1 * time.Second
	// pollInterval: cadence of the deadline-bounded polling loops.  2 ms is
	// short enough to barely add latency to a 200 ms total, cheap enough that
	// 500 polls/sec of single-pid /proc/mem reads is invisible CPU.
	pollInterval = 2 * time.Millisecond
)

const (
	stageHandleSlot = 0
	stagePidSlot    = 8
	stageStatusSlot = 16
	stageGateSlot   = 24
	stageLoadedSlot = 32
	stageCodeSlot   = 40
	stageMagicSlot  = 48

	stageMailboxMagic = 0x5846494e4a454354

	stageStatusReady        = 1
	stageStatusProcessNamed = 2
	stageStatusDone         = 3

	stageGateReject  = 0
	stageGateRestore = 1
	stageGateAccept  = 2
)

type TrapStrategy int

const (
	TrapStrategyJniSetArgV0 TrapStrategy = iota
	TrapStrategyDirectStageCave
)

func (s TrapStrategy) String() string {
	switch s {
	case TrapStrategyDirectStageCave:
		return "direct-stage-cave"
	default:
		return "jni-setArgV0"
	}
}

func uint64Bytes(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func discardTrapPageBestEffort(pid int, addr uint64, size int, reason string, attrs ...any) {
	err := DiscardRemotePrivatePages(pid, addr, size)
	logAttrs := append([]any{"pid", pid, "addr", addr}, attrs...)
	if err == nil {
		logger.Debug("trap page private copy discarded", append(logAttrs, "reason", reason)...)
		return
	}
	if errors.Is(err, ErrRemoteDiscardUnsupported) {
		logger.Debug("trap page private-copy discard unavailable; continuing with byte-level restore",
			append(logAttrs, "reason", reason, "error", err)...)
		return
	}
	logger.Debug("trap page private-copy discard failed; continuing with byte-level restore",
		append(logAttrs, "reason", reason, "error", err)...)
}

func stageCodeMappedFromPath(ranges []MapRange, stageCodeAddr uint64, stagePath string) bool {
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
		// The current stub maps the stage from the app sandbox as executable code.
		// Some development builds used an anonymous executable fallback, so keep
		// both matches valid. The mailbox pid/status/magic check is the identity
		// proof; accepting this keeps the setArgV0 timing generic without
		// app-specific linker-delay hacks.
		return (stagePath != "" && sameAndroidDataPath(r.Path, stagePath)) ||
			isAnonymousMapPath(r.Path) ||
			strings.Contains(r.Path, "libandroid_runtime.so")
	}
	return false
}

func isAnonymousMapPath(path string) bool {
	return path == "" || strings.HasPrefix(path, "[anon:") || strings.HasPrefix(path, "[anon_shmem:")
}

func sameAndroidDataPath(a, b string) bool {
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

func procStatusUID(pid int) (int, bool) {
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

func processNameMatchesPackage(argv0, pkgName string) bool {
	return argv0 == pkgName || strings.HasPrefix(argv0, pkgName+":")
}

// RunInjector orchestrates the stub-and-stage injection:
//   - patches setArgV0 with either the full stub or a compact direct-stage trap,
//     selected from the real symbol size before writing;
//   - unrelated forks tail-call the real setArgV0 unchanged;
//   - on the first matching fork, the stub creates a RW mailbox, maps the stage
//     file RX and branches to it with x16 = mailbox;
//   - the stage announces itself via that mailbox, then spins;
//   - the injector restores the child's setArgV0 page, releases the spin, then
//     gates each payload in libPaths (in order): it waits for that payload's
//     dlopen to complete and acks so the stage advances to the next. Once every
//     payload is loaded it unlinks each one's soinfo + hides its VMA ranges,
//     then hides the stage region.
//
// libPaths are loaded in the given order into the single trapped child.
// apiLevel selects the right soinfo struct offsets for the running Android
// version (resolved at startup via getprop ro.build.version.sdk).
func RunInjector(pkgName string, libPaths []string, zygotePid int, mainActivity string, apiLevel int, launchActivity bool, waitTimeout time.Duration, autostartSymbol, autostartArg string, stageMode StubStageMode, trapStrategy TrapStrategy, targetPID int, processName string) (int, error) {
	startedAt := time.Now()
	logger.Info("stage injector start", "package", pkgName, "api", apiLevel, "trap", trapStrategy.String())

	targetUID := GetAppUID(pkgName)
	if targetUID <= 0 {
		return 0, fmt.Errorf("resolve uid for %s", pkgName)
	}
	logger.Debug("resolved app uid", "package", pkgName, "uid", targetUID)

	// Clear any stale per-UID entries from a previous injection into this app.
	// This is intentionally forced even when the current run has --vma-hide=never:
	// KPM state is kernel-global and may outlive the previous xfinject process,
	// so an old xfqtrace-hide entry can hide the newly-created stage mapping from
	// /proc/<pid>/maps before this run has opted into hiding anything.
	if err := clearHiddenVmasForUID(targetUID, true); err != nil {
		logger.Debug("clear stale vma_hide", "uid", targetUID, "error", err)
	} else {
		logger.Debug("cleared stale vma_hide", "uid", targetUID)
	}

	const libAndroidPath = "/system/lib64/libandroid_runtime.so"
	const jniSetArgV0Symbol = "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring"
	const directStageCaveSymbol = "_ZN7android14AndroidRuntime7startVmEPP7_JavaVMPP7_JNIEnvbb"

	trapSymbol := jniSetArgV0Symbol
	codeSymbol := jniSetArgV0Symbol
	trapPatchSize := CUSTOM_TRAP_SIZE
	codePatchSize := CUSTOM_TRAP_SIZE
	trapSymbolSize, trapSymbolSizeErr := FindSymbolSize(libAndroidPath, trapSymbol)
	logger.Debug("trap preflight: setArgV0 symbol",
		"symbol", trapSymbol, "symbol_size", trapSymbolSize,
		"required_full_stub", CUSTOM_TRAP_SIZE, "error", trapSymbolSizeErr)
	selectedTrapStrategy := trapStrategy
	if trapSymbolSizeErr == nil {
		selected, selectErr := chooseTrapStrategy(trapStrategy, trapSymbolSize)
		if selectErr != nil {
			logger.Error("trap preflight: strategy selection failed",
				"requested_strategy", trapStrategy.String(), "symbol", trapSymbol,
				"symbol_size", trapSymbolSize, "error", selectErr)
			return 0, selectErr
		}
		selectedTrapStrategy = selected
		if selected != trapStrategy {
			logger.Info("setArgV0 symbol too small; selecting compact direct-stage trap before patch",
				"symbol_size", trapSymbolSize, "full_stub_size", CUSTOM_TRAP_SIZE,
				"compact_trap_size", DIRECT_CUSTOM_TRAP_SIZE,
				"requested_strategy", trapStrategy.String(), "selected_strategy", selected.String())
		}
		trapStrategy = selected
	} else {
		logger.Debug("trap preflight: setArgV0 symbol size unavailable; retaining requested strategy",
			"symbol", trapSymbol, "requested_strategy", trapStrategy.String(), "error", trapSymbolSizeErr)
	}
	if trapStrategy == TrapStrategyDirectStageCave {
		// Android builds can expose a setArgV0 symbol smaller than the full
		// file-backed stub. The compact trap only branches to a separate
		// executable code cave, so the patch stays within the real symbol.
		trapPatchSize = DIRECT_CUSTOM_TRAP_SIZE
		codeSymbol = directStageCaveSymbol
		codePatchSize = DLOPEN_STAGE_SIZE
	}

	codeSymbolSize, codeSymbolSizeErr := FindSymbolSize(libAndroidPath, codeSymbol)
	logger.Debug("trap preflight: selected patch plan",
		"requested_strategy", selectedTrapStrategy.String(), "selected_strategy", trapStrategy.String(),
		"trap_symbol", trapSymbol, "trap_symbol_size", trapSymbolSize,
		"trap_symbol_size_error", trapSymbolSizeErr, "trap_patch_size", trapPatchSize,
		"code_symbol", codeSymbol, "code_symbol_size", codeSymbolSize,
		"code_symbol_size_error", codeSymbolSizeErr, "code_patch_size", codePatchSize)

	trapAddr, err := FindSymbolAddress(zygotePid, libAndroidPath, "libandroid_runtime.so", trapSymbol)
	if err != nil {
		logger.Error("trap preflight: resolve trap runtime address failed",
			"pid", zygotePid, "symbol", trapSymbol, "symbol_size", trapSymbolSize,
			"trap_patch_size", trapPatchSize, "error", err)
		return 0, fmt.Errorf("resolve trap symbol %s: %w", trapSymbol, err)
	}
	codeAddr, err := FindSymbolAddress(zygotePid, libAndroidPath, "libandroid_runtime.so", codeSymbol)
	if err != nil {
		logger.Error("trap preflight: resolve stage code runtime address failed",
			"pid", zygotePid, "symbol", codeSymbol, "symbol_size", codeSymbolSize,
			"code_patch_size", codePatchSize, "strategy", trapStrategy.String(), "error", err)
		return 0, fmt.Errorf("resolve stub code symbol %s: %w", codeSymbol, err)
	}
	logger.Debug("resolved trap symbols",
		"pid", zygotePid, "trap_symbol", trapSymbol, "trap_addr", trapAddr,
		"trap_symbol_size", trapSymbolSize, "trap_patch_size", trapPatchSize,
		"code_symbol", codeSymbol, "code_addr", codeAddr,
		"code_symbol_size", codeSymbolSize, "code_patch_size", codePatchSize,
		"strategy", trapStrategy.String(), "path", libAndroidPath)

	// Probe the actual runtime VMAs before any write. ELF st_size describes the
	// function boundary; maps capacity describes only the contiguous mapped bytes
	// available to the address. Logging both makes Android-version failures clear.
	zygoteRanges, mapsErr := ParseMaps(zygotePid)
	if mapsErr != nil {
		logger.Error("trap preflight: parse zygote maps failed", "pid", zygotePid, "error", mapsErr)
	} else {
		logRuntimeCapacity := func(kind, symbol string, addr uint64, symbolSize uint64, required int) {
			r, ok := FindMapRangeContaining(zygoteRanges, addr)
			if !ok {
				logger.Error("trap preflight: runtime address is not mapped", "kind", kind,
					"symbol", symbol, "addr", addr, "symbol_size", symbolSize,
					"required_size", required, "strategy", trapStrategy.String())
				return
			}
			capacity := MapCapacityFrom(r, addr)
			logger.Debug("trap preflight: runtime VMA capacity", "kind", kind, "symbol", symbol,
				"addr", addr, "symbol_size", symbolSize, "required_size", required,
				"map_start", r.Start, "map_end", r.End, "map_capacity", capacity,
				"map_fits", capacity >= uint64(required), "perms", r.Perms, "path", r.Path,
				"map_offset", r.Offset, "addr_file_offset", r.Offset+(addr-r.Start),
				"strategy", trapStrategy.String())
		}
		logRuntimeCapacity("trap", trapSymbol, trapAddr, trapSymbolSize, trapPatchSize)
		logRuntimeCapacity("stage-code", codeSymbol, codeAddr, codeSymbolSize, codePatchSize)
	}

	libAndroidBytes, err := os.ReadFile(libAndroidPath)
	if err != nil {
		logger.Error("trap preflight: read libandroid_runtime failed", "path", libAndroidPath, "error", err)
		return 0, fmt.Errorf("read %s: %w", libAndroidPath, err)
	}
	logger.Debug("trap preflight: libandroid_runtime loaded", "path", libAndroidPath, "elf_size", len(libAndroidBytes),
		"trap_symbol", trapSymbol, "trap_patch_size", trapPatchSize,
		"code_symbol", codeSymbol, "code_patch_size", codePatchSize)

	trapOff, err := FindSymbolOffset(libAndroidPath, trapSymbol)
	if err != nil {
		return 0, fmt.Errorf("resolve trap symbol offset: %w", err)
	}
	trapSymbolSizeCheck, trapSymbolSizeCheckErr := FindSymbolSize(libAndroidPath, trapSymbol)
	logger.Debug("trap preflight: trap file symbol", "symbol", trapSymbol, "offset", trapOff,
		"symbol_size", trapSymbolSizeCheck, "patch_size", trapPatchSize, "error", trapSymbolSizeCheckErr)
	if trapSymbolSizeCheckErr == nil && trapSymbolSizeCheck > 0 && trapSymbolSizeCheck < uint64(trapPatchSize) {
		logger.Error("trap preflight: trap patch exceeds symbol", "symbol", trapSymbol,
			"symbol_size", trapSymbolSizeCheck, "trap_patch_size", trapPatchSize,
			"required_full_stub", CUSTOM_TRAP_SIZE, "required_compact_stub", DIRECT_CUSTOM_TRAP_SIZE,
			"strategy", trapStrategy.String())
		return 0, fmt.Errorf("trap patch size %d exceeds symbol %s size %d in %s", trapPatchSize, trapSymbol, trapSymbolSizeCheck, libAndroidPath)
	}
	codeOff, err := FindSymbolOffset(libAndroidPath, codeSymbol)
	if err != nil {
		return 0, fmt.Errorf("resolve code symbol offset: %w", err)
	}
	codeSymbolSizeCheck, codeSymbolSizeCheckErr := FindSymbolSize(libAndroidPath, codeSymbol)
	logger.Debug("trap preflight: stage code symbol", "symbol", codeSymbol, "offset", codeOff,
		"symbol_size", codeSymbolSizeCheck, "patch_size", codePatchSize, "error", codeSymbolSizeCheckErr)
	if codeSymbolSizeCheckErr == nil && codeSymbolSizeCheck > 0 && codeSymbolSizeCheck < uint64(codePatchSize) {
		logger.Error("trap preflight: stage code patch exceeds code symbol", "symbol", codeSymbol,
			"symbol_size", codeSymbolSizeCheck, "code_patch_size", codePatchSize,
			"required_stage_size", DLOPEN_STAGE_SIZE, "strategy", trapStrategy.String())
		return 0, fmt.Errorf("code patch size %d exceeds code symbol %s size %d in %s", codePatchSize, codeSymbol, codeSymbolSizeCheck, libAndroidPath)
	}
	logger.Debug("trap preflight: file ranges",
		"trap_symbol", trapSymbol, "trap_offset", trapOff, "trap_symbol_size", trapSymbolSizeCheck,
		"trap_patch_size", trapPatchSize, "trap_range_end", trapOff+uint64(trapPatchSize),
		"code_symbol", codeSymbol, "code_offset", codeOff, "code_symbol_size", codeSymbolSizeCheck,
		"code_patch_size", codePatchSize, "code_range_end", codeOff+uint64(codePatchSize),
		"elf_size", len(libAndroidBytes))
	if int(trapOff)+trapPatchSize > len(libAndroidBytes) {
		logger.Error("trap preflight: trap file range exceeds ELF", "offset", trapOff, "patch_size", trapPatchSize,
			"elf_size", len(libAndroidBytes), "range_end", trapOff+uint64(trapPatchSize))
		return 0, fmt.Errorf("trap offset %d+%d exceeds %s size %d",
			trapOff, trapPatchSize, libAndroidPath, len(libAndroidBytes))
	}
	if int(codeOff)+codePatchSize > len(libAndroidBytes) {
		logger.Error("trap preflight: stage code file range exceeds ELF", "offset", codeOff, "patch_size", codePatchSize,
			"elf_size", len(libAndroidBytes), "range_end", codeOff+uint64(codePatchSize))
		return 0, fmt.Errorf("code offset %d+%d exceeds %s size %d",
			codeOff, codePatchSize, libAndroidPath, len(libAndroidBytes))
	}
	trapDiskBytes := libAndroidBytes[trapOff : int(trapOff)+trapPatchSize]
	codeDiskBytes := libAndroidBytes[codeOff : int(codeOff)+codePatchSize]

	trapOrigBackup, err := ReadMem(zygotePid, trapAddr, trapPatchSize)
	if err != nil || len(trapOrigBackup) != trapPatchSize {
		logger.Error("trap preflight: read original trap bytes failed", "pid", zygotePid, "addr", trapAddr,
			"size", trapPatchSize, "got", len(trapOrigBackup), "error", err)
		return 0, fmt.Errorf("read trap bytes: len=%d err=%w", len(trapOrigBackup), err)
	}
	codeOrigBackup, err := ReadMem(zygotePid, codeAddr, codePatchSize)
	if err != nil || len(codeOrigBackup) != codePatchSize {
		logger.Error("trap preflight: read original stage code bytes failed", "pid", zygotePid, "addr", codeAddr,
			"size", codePatchSize, "got", len(codeOrigBackup), "error", err)
		return 0, fmt.Errorf("read code cave bytes: len=%d err=%w", len(codeOrigBackup), err)
	}
	logger.Debug("trap preflight: original bytes captured", "trap_addr", trapAddr, "trap_size", len(trapOrigBackup),
		"code_addr", codeAddr, "code_size", len(codeOrigBackup),
		"trap_matches_disk", bytes.Equal(trapOrigBackup, trapDiskBytes),
		"code_matches_disk", bytes.Equal(codeOrigBackup, codeDiskBytes))
	if !bytes.Equal(trapOrigBackup, trapDiskBytes) {
		logger.Warn("zygote trap differs from on-disk; self-healing before injection",
			"addr", trapAddr, "size", trapPatchSize, "symbol", trapSymbol)
		if err := WriteMem(zygotePid, trapAddr, trapDiskBytes); err != nil {
			return 0, fmt.Errorf("self-heal write: %w", err)
		}
		verify, err := ReadMem(zygotePid, trapAddr, trapPatchSize)
		if err != nil || !bytes.Equal(verify, trapDiskBytes) {
			return 0, fmt.Errorf("self-heal verify failed: trap bytes still differ from disk")
		}
		logger.Info("zygote trap self-healed from disk", "addr", trapAddr)
		trapOrigBackup = trapDiskBytes
	}
	if !bytes.Equal(codeOrigBackup, codeDiskBytes) {
		logger.Warn("zygote code cave differs from on-disk; self-healing before injection",
			"addr", codeAddr, "size", codePatchSize, "symbol", codeSymbol)
		if err := WriteMem(zygotePid, codeAddr, codeDiskBytes); err != nil {
			return 0, fmt.Errorf("self-heal code cave write: %w", err)
		}
		verify, err := ReadMem(zygotePid, codeAddr, codePatchSize)
		if err != nil || !bytes.Equal(verify, codeDiskBytes) {
			return 0, fmt.Errorf("self-heal verify failed: code cave bytes still differ from disk")
		}
		logger.Info("zygote code cave self-healed from disk", "addr", codeAddr)
		codeOrigBackup = codeDiskBytes
	}
	discardTrapPageBestEffort(zygotePid, trapAddr, trapPatchSize, "pre-injection self-heal trap")
	if codeAddr != trapAddr {
		discardTrapPageBestEffort(zygotePid, codeAddr, codePatchSize, "pre-injection self-heal code cave")
	}

	linkerBase, err := GetModuleBase(zygotePid, "linker64")
	if err != nil {
		return 0, fmt.Errorf("linker64 base: %w", err)
	}
	const linkerPath = "/system/bin/linker64"
	dlopenOff, err := FindSymbolOffset(linkerPath, "__loader_dlopen")
	if err != nil {
		return 0, fmt.Errorf("resolve __loader_dlopen: %w", err)
	}
	dlopenAddr := linkerBase + dlopenOff
	logger.Debug("resolved symbol", "symbol", "__loader_dlopen", "addr", dlopenAddr, "path", linkerPath)

	var dlsymAddr uint64
	if autostartSymbol != "" {
		dlsymName := "dlsym"
		dlsymOff, err := FindSymbolOffset(linkerPath, dlsymName)
		if err != nil {
			dlsymName = "__loader_dlsym"
			dlsymOff, err = FindSymbolOffset(linkerPath, dlsymName)
			if err != nil {
				return 0, fmt.Errorf("resolve dlsym for autostart: %w", err)
			}
		}
		dlsymAddr = linkerBase + dlsymOff
		logger.Debug("resolved symbol", "symbol", dlsymName, "addr", dlsymAddr, "path", linkerPath)
	}

	stageImage, err := BuildDlopenStageImage(dlopenAddr, dlsymAddr, trapAddr, libPaths, autostartSymbol, autostartArg)
	if err != nil {
		return 0, err
	}
	stagePath := ""
	var fullStub []byte
	if trapStrategy == TrapStrategyDirectStageCave {
		fullStub, err = BuildDirectStageStubShellcode(zygotePid, trapAddr, codeAddr)
		if err != nil {
			return 0, err
		}
		logger.Debug("stage prepared for direct executable code cave", "code_addr", codeAddr, "size", len(stageImage), "symbol", codeSymbol)
	} else {
		stagePath, err = writeStageIntoShortAppDir(pkgName, stageImage, targetUID)
		if err != nil {
			return 0, fmt.Errorf("write stage: %w", err)
		}
		defer os.Remove(stagePath)
		logger.Debug("stage written", "stage_path", stagePath, "size", len(stageImage))
		fullStub, err = BuildStubShellcodeWithMode(zygotePid, trapAddr, stagePath, targetUID, stageMode)
		if err != nil {
			return 0, err
		}
	}
	trapPatch := fullStub

	prevChildren := ChildrenOf(zygotePid)
	logger.Debug("snapshot zygote children", "count", len(prevChildren))

	logger.Info("install trap", "addr", trapAddr, "size", len(trapPatch), "code_addr", codeAddr, "code_size", len(fullStub), "trap", trapStrategy.String())
	if codeAddr != trapAddr {
		codePatch := fullStub
		if trapStrategy == TrapStrategyDirectStageCave {
			codePatch = stageImage
		}
		if err := WriteMem(zygotePid, codeAddr, codePatch); err != nil {
			return 0, fmt.Errorf("write code cave: %w", err)
		}
	}
	if err := WriteMem(zygotePid, trapAddr, trapPatch); err != nil {
		return 0, fmt.Errorf("write trap: %w", err)
	}
	zygoteRestored := false
	restoreZygote := func() {
		if zygoteRestored {
			return
		}
		if err := WriteMem(zygotePid, trapAddr, trapOrigBackup); err != nil {
			logger.Error("restore zygote trap WRITE failed — stub still installed; next run will self-heal",
				"addr", trapAddr, "error", err)
			return
		}
		if codeAddr != trapAddr {
			if err := WriteMem(zygotePid, codeAddr, codeOrigBackup); err != nil {
				logger.Error("restore zygote code cave WRITE failed — stub still installed; next run will self-heal",
					"addr", codeAddr, "error", err)
				return
			}
		}
		after, err := ReadMem(zygotePid, trapAddr, trapPatchSize)
		if err != nil {
			logger.Error("restore zygote trap VERIFY-READ failed",
				"addr", trapAddr, "error", err)
			return
		}
		if !bytes.Equal(after, trapOrigBackup) {
			logger.Error("restore zygote trap VERIFY MISMATCH — stub still installed; next run will self-heal",
				"addr", trapAddr)
			return
		}
		if codeAddr != trapAddr {
			codeAfter, err := ReadMem(zygotePid, codeAddr, codePatchSize)
			if err != nil {
				logger.Error("restore zygote code cave VERIFY-READ failed",
					"addr", codeAddr, "error", err)
				return
			}
			if !bytes.Equal(codeAfter, codeOrigBackup) {
				logger.Error("restore zygote code cave VERIFY MISMATCH — stub still installed; next run will self-heal",
					"addr", codeAddr)
				return
			}
		}
		discardTrapPageBestEffort(zygotePid, trapAddr, trapPatchSize, "restore zygote trap")
		if codeAddr != trapAddr {
			discardTrapPageBestEffort(zygotePid, codeAddr, codePatchSize, "restore zygote code cave")
		}
		logger.Debug("zygote trap restored", "addr", trapAddr, "code_addr", codeAddr)
		zygoteRestored = true
	}
	defer restoreZygote()

	if launchActivity {
		// --activity-clear-task forces a cold respawn even if a stale task record
		// exists (e.g. from a prior force-stop or failed injection), so zygote
		// always forks a fresh child for our trap to catch.
		if err := LaunchPackage(pkgName, mainActivity); err != nil {
			return 0, fmt.Errorf("launch %s: %w", pkgName, err)
		}
	} else {
		logger.Info("waiting for natural app launch", "package", pkgName)
	}

	zygoteBase, err := GetModuleBase(zygotePid, "libandroid_runtime.so")
	if err != nil {
		return 0, fmt.Errorf("zygote libandroid_runtime base: %w", err)
	}

	// Self-identifying scan: poll all new zygote children, look in each for the
	// stub-created RW anonymous mailbox whose pid slot matches the candidate's
	// pid and status >= 1. Only stage_dlopen publishes pid/status, so the match
	// is unambiguous — no cmdline guessing, no racy ordering with unrelated
	// background services that fork from zygote concurrently.
	if waitTimeout <= 0 {
		waitTimeout = detectTimeout
	}
	detectDeadline := time.Now().Add(waitTimeout)
	logger.Info("waiting for stage",
		"package", pkgName,
		"zygote_pid", zygotePid,
		"mailbox_off", uint64(DLOPEN_STAGE_MAILBOX_OFF),
		"timeout_ms", waitTimeout.Milliseconds(),
	)
	var childPid int
	var childMailboxAddr uint64
	var childStageCodeAddr uint64
	loggedCandidates := make(map[int]bool)
stageDetectLoop:
	for time.Now().Before(detectDeadline) {
		for pid := range ChildrenOf(zygotePid) {
			if targetPID > 0 && pid != targetPID {
				continue
			}
			if prevChildren[pid] || !IsProcessAlive(pid) {
				continue
			}
			ranges, err := ParseMaps(pid)
			if err != nil {
				if !loggedCandidates[pid] {
					logger.Debug("stage candidate maps unavailable", "pid", pid, "error", err)
					loggedCandidates[pid] = true
				}
				continue
			}
			// First pass: locate libandroid_runtime.so base. This MUST be a
			// separate pass from mailbox scanning below: ASLR places the stage
			// bookkeeping VMAs either below or above libandroid_runtime.so, and
			// the maps are address-sorted. Discovering childBase inline meant
			// that whenever the stage mapping sorted first (lower address), the
			// match was gated on a childBase that was still 0, so the spinning
			// child was skipped — detection then succeeded or timed out at
			// random depending on the per-boot ASLR layout.
			var childBase uint64
			for _, r := range ranges {
				if r.Path != "" && strings.Contains(r.Path, "libandroid_runtime.so") {
					childBase = r.Start
					break
				}
			}
			if !loggedCandidates[pid] {
				rwxAnon := 0
				xfiStatus := ""
				for _, r := range ranges {
					if r.Perms == "rwxp" && isAnonymousMapPath(r.Path) {
						rwxAnon++
					}
					if isAnonymousMapPath(r.Path) && strings.HasPrefix(r.Perms, "rw") && r.End-r.Start >= DLOPEN_STAGE_MAILBOX_SIZE {
						if val, err := ReadMem(pid, r.Start, DLOPEN_STAGE_MAILBOX_SIZE); err == nil && len(val) == DLOPEN_STAGE_MAILBOX_SIZE {
							pidField := binary.LittleEndian.Uint64(val[stagePidSlot : stagePidSlot+8])
							status := binary.LittleEndian.Uint64(val[stageStatusSlot : stageStatusSlot+8])
							stageCode := binary.LittleEndian.Uint64(val[stageCodeSlot : stageCodeSlot+8])
							magic := binary.LittleEndian.Uint64(val[stageMagicSlot : stageMagicSlot+8])
							if int(pidField) == pid && status >= 1 && status <= 4 &&
								magic == stageMailboxMagic &&
								stageCodeMappedFromPath(ranges, stageCode, stagePath) {
								xfiStatus = fmt.Sprintf("base=0x%x pid=%d status=%d stage_code=0x%x", r.Start, pidField, status, stageCode)
							}
						}
					}
				}
				trapState := "unknown"
				trapHead := ""
				if childBase != 0 {
					childTrapAddr := childBase + (trapAddr - zygoteBase)
					if b, err := ReadMem(pid, childTrapAddr, min(16, len(trapPatch))); err == nil {
						trapHead = fmt.Sprintf("%x", b)
						switch {
						case len(b) <= len(trapPatch) && bytes.Equal(b, trapPatch[:len(b)]):
							trapState = "installed"
						case len(b) <= len(trapOrigBackup) && bytes.Equal(b, trapOrigBackup[:len(b)]):
							trapState = "original"
						default:
							trapState = "other"
						}
					}
				}
				cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
				cmdlineText := strings.ReplaceAll(string(cmdline), "\x00", " ")
				statusUID := ""
				if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
					for _, line := range strings.Split(string(status), "\n") {
						if strings.HasPrefix(line, "Uid:") {
							statusUID = strings.TrimSpace(line)
							break
						}
					}
				}
				logger.Debug("stage candidate observed",
					"pid", pid,
					"cmdline", strings.TrimSpace(cmdlineText),
					"status_uid", statusUID,
					"maps", len(ranges),
					"child_base", childBase,
					"rwx_anon", rwxAnon,
					"xfi_status", xfiStatus,
					"trap_state", trapState,
					"trap_head", trapHead,
				)
				loggedCandidates[pid] = true
			}
			if childBase == 0 {
				continue
			}
			// Second pass: find the stage mailbox and match the pid + status that
			// stage_dlopen wrote. The stub stores the RX stage mapping base in the
			// debug slot before branching so we can hide that executable VMA too.
			var candidateMailbox uint64
			var candidateStageCode uint64
			var candidateSetArgV0 uint64
			for _, r := range ranges {
				if !isAnonymousMapPath(r.Path) || !strings.HasPrefix(r.Perms, "rw") || r.End-r.Start < DLOPEN_STAGE_MAILBOX_OFF+DLOPEN_STAGE_MAILBOX_SIZE {
					continue
				}
				mb := r.Start + DLOPEN_STAGE_MAILBOX_OFF
				val, err := ReadMem(pid, mb, DLOPEN_STAGE_MAILBOX_SIZE)
				if err != nil || len(val) != DLOPEN_STAGE_MAILBOX_SIZE {
					continue
				}
				pidField := int(binary.LittleEndian.Uint64(val[stagePidSlot : stagePidSlot+8]))
				status := binary.LittleEndian.Uint64(val[stageStatusSlot : stageStatusSlot+8])
				stageCode := binary.LittleEndian.Uint64(val[stageCodeSlot : stageCodeSlot+8])
				magic := binary.LittleEndian.Uint64(val[stageMagicSlot : stageMagicSlot+8])
				if pidField == pid &&
					status >= stageStatusReady &&
					status < stageStatusDone &&
					magic == stageMailboxMagic &&
					stageCodeMappedFromPath(ranges, stageCode, stagePath) {
					candidateMailbox = mb
					candidateStageCode = stageCode
					candidateSetArgV0 = childBase + (trapAddr - zygoteBase)
					break
				}
			}
			if candidateMailbox == 0 {
				continue
			}

			logger.Info("stage ready",
				"child_pid", pid,
				"mailbox", candidateMailbox,
				"value", uint64(stageStatusReady),
			)

			// Revert the trap in this child's setArgV0 page so the stage's BLR
			// lands on real code instead of looping back into our stub. Zygote
			// itself stays trapped until an accepted process loads the payload.
			if err := WriteMem(pid, candidateSetArgV0, trapOrigBackup); err != nil {
				return pid, fmt.Errorf("restore child trap: %w", err)
			}
			discardTrapPageBestEffort(pid, candidateSetArgV0, trapPatchSize, "restore child trap")
			logger.Debug("child trap restored",
				"child_pid", pid,
				"addr", candidateSetArgV0,
				"size", len(trapOrigBackup),
			)

			// Release the single real setArgV0 call.  The stage will then publish
			// status=2 before any payload dlopen.  At that point the child has
			// crossed Android app specialization and carries the target app UID.
			// Keep argv0 as evidence only: on some protected/large apps the final
			// /proc/<pid>/cmdline is not visible until this native stack returns,
			// so blocking here for the final string can deadlock startup and cause
			// ActivityManager's "failed to attach" kill.
			if err := WriteMem(pid, candidateMailbox+stageGateSlot, uint64Bytes(stageGateRestore)); err != nil {
				return pid, fmt.Errorf("signal stage restore: %w", err)
			}
			logger.Debug("stage restore signaled", "child_pid", pid, "mailbox", candidateMailbox, "slot", uint64(stageGateSlot), "value", uint64(stageGateRestore))

			for time.Now().Before(detectDeadline) {
				if !IsProcessAlive(pid) {
					logger.Info("stage child exited before process-ready decision", "child_pid", pid)
					continue stageDetectLoop
				}
				val, err := ReadMem(pid, candidateMailbox+stageStatusSlot, 8)
				if err == nil && len(val) == 8 && binary.LittleEndian.Uint64(val) >= stageStatusDone {
					logger.Debug("stage child already done before decision", "child_pid", pid)
					continue stageDetectLoop
				}
				if err == nil && len(val) == 8 && binary.LittleEndian.Uint64(val) >= stageStatusProcessNamed {
					var argv0 string
					var argvErr error
					var procUID int
					var uidOK bool
					for {
						argv0, argvErr = procCmdlineArgv0(pid)
						procUID, uidOK = procStatusUID(pid)
						if time.Now().After(detectDeadline) || !IsProcessAlive(pid) {
							break
						}
						if uidOK && targetUID > 0 && procUID != targetUID {
							// Wrong Linux app id: this is not our package.  Release it
							// immediately so unrelated forks do not stall behind our trap.
							break
						}
						if uidOK && targetUID > 0 && procUID == targetUID {
							break
						}
						logger.Debug("stage child waiting for target uid",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"uid_ok", uidOK,
							"target_uid", targetUID,
						)
						time.Sleep(pollInterval)
					}
					nameOK := argvErr == nil && processNameMatchesPackage(argv0, pkgName)
					uidMatches := uidOK && targetUID > 0 && procUID == targetUID
					// 多进程 app（闲鱼/快手/shopee 等）：第一个 fork 往往是
					// :channel/:push/:widgetProvider 等子进程，而目标 so 的函数在
					// 主进程里执行。payload 必须进主进程——明确识别为子进程
					// （argv0 == pkgName:xxx）时拒绝并继续等下一个 fork；
					// argv0 不可见（protected app）时仍按 UID 兜底接受。
					isSubProc := argvErr == nil && argv0 != pkgName &&
						strings.HasPrefix(argv0, pkgName+":")
					if uidMatches && isSubProc {
						if !IsProcessAlive(pid) {
							logger.Debug("sub-process stage child exited before reject",
								"child_pid", pid, "argv0", argv0)
							continue stageDetectLoop
						}
						if err := WriteMem(pid, candidateMailbox+stageGateSlot, uint64Bytes(stageGateReject)); err != nil {
							if !IsProcessAlive(pid) {
								logger.Debug("sub-process stage child exited before reject gate write",
									"child_pid", pid, "argv0", argv0, "error", err)
								continue stageDetectLoop
							}
							return pid, fmt.Errorf("reject sub-process stage child: %w", err)
						}
						logger.Debug("stage child rejected (sub-process; waiting for main process)",
							"child_pid", pid,
							"argv0", argv0,
						)
						continue stageDetectLoop
					}
					if !uidMatches {
						if !IsProcessAlive(pid) {
							logger.Debug("stage child exited before target uid match",
								"child_pid", pid,
								"argv0", argv0,
								"argv_err", argvErr,
								"uid", procUID,
								"uid_ok", uidOK,
								"target_uid", targetUID,
							)
							continue stageDetectLoop
						}
						if err := WriteMem(pid, candidateMailbox+stageGateSlot, uint64Bytes(stageGateReject)); err != nil {
							if !IsProcessAlive(pid) {
								logger.Debug("stage child exited before reject gate write",
									"child_pid", pid,
									"argv0", argv0,
									"argv_err", argvErr,
									"uid", procUID,
									"uid_ok", uidOK,
									"target_uid", targetUID,
									"error", err,
								)
								continue stageDetectLoop
							}
							return pid, fmt.Errorf("reject non-target stage child: %w", err)
						}
						logger.Debug("stage child rejected",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"uid_ok", uidOK,
							"target_uid", targetUID,
						)
						continue stageDetectLoop
					}
					if !nameOK {
						logger.Debug("stage child uid matched while argv0 is not settled; accepting by uid",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"target_uid", targetUID,
						)
					}
					if err := WriteMem(pid, candidateMailbox+stageGateSlot, uint64Bytes(stageGateAccept)); err != nil {
						return pid, fmt.Errorf("accept stage child: %w", err)
					}
					childPid = pid
					childMailboxAddr = candidateMailbox
					childStageCodeAddr = candidateStageCode
					if err := registerVmaHideSession(childPid, targetUID, pkgName); err != nil {
						logger.Warn("vma_hide session register failed (non-fatal)", "child_pid", childPid, "uid", targetUID, "error", err)
					} else if VmaHideUsable() && vmaHideRegistry {
						logger.Info("vma_hide session registered", "child_pid", childPid, "uid", targetUID, "package", pkgName, "module", vmaHideModuleName)
					}
					logger.Info("stage child accepted",
						"child_pid", childPid,
						"mailbox", childMailboxAddr,
						"uid", procUID,
						"uid_match", uidMatches,
					)
					break stageDetectLoop
				}
				time.Sleep(pollInterval)
			}
		}
		time.Sleep(pollInterval)
	}
	if childPid == 0 {
		return 0, fmt.Errorf("stage mailbox timeout (no matching %s child appeared)", pkgName)
	}

	// Gated load loop. The stage loads libPaths in order; for each payload i it
	// publishes loaded>=i+1 once its dlopen returns (handle in the handle slot,
	// held stable until we ack), then spins for gate>=i+3. We confirm the handle
	// and ack so the stage advances to payload i+1.
	//
	// The soinfo-unlink + VMA-hide teardown is DEFERRED to after every payload is
	// loaded (below). Unlinking a soinfo that happens to be the linker's solist
	// tail leaves the linker's internal tail pointer dangling at the orphaned
	// node, so the NEXT dlopen chains its soinfo onto that node and becomes
	// unreachable from the list head — which silently dropped payload i+1 from
	// the walk. Tearing everything down only once loading is finished keeps the
	// chain intact for every payload and matches the original post-stage timing.
	payloadHandles := make([]uint64, len(libPaths))
	precleaned := make([]bool, len(libPaths))
	soinfoUnlinked := 0
	vmaRangesTotal, vmaHiddenTotal := 0, 0
	for i, libPath := range libPaths {
		var handle uint64
		gotLoaded := false
		dlopenDeadline := time.Now().Add(dlopenTimeout)
		for time.Now().Before(dlopenDeadline) {
			if !IsProcessAlive(childPid) {
				return childPid, fmt.Errorf("child exited before dlopen of payload %d (%s)", i, libPath)
			}
			val, err := ReadMem(childPid, childMailboxAddr, stageLoadedSlot+8)
			if err == nil && len(val) == stageLoadedSlot+8 &&
				binary.LittleEndian.Uint64(val[stageLoadedSlot:stageLoadedSlot+8]) >= uint64(i+1) {
				handle = binary.LittleEndian.Uint64(val[0:8])
				gotLoaded = true
				break
			}
			time.Sleep(pollInterval)
		}
		if !gotLoaded {
			logger.Warn("dlopen wait timed out — payload may not be loaded",
				"index", i, "payload", libPath, "mailbox", childMailboxAddr)
		} else if handle == 0 {
			logger.Warn("dlopen returned null — payload not loaded", "index", i, "payload", libPath)
		} else {
			logger.Info("dlopen complete", "index", i, "payload", libPath, "handle", handle)
		}
		payloadHandles[i] = handle

		// Keep the child suspended in the stage gate while removing the freshly
		// loaded payload from linker visibility. Releasing the final gate first
		// lets the app resume with a visible foreign VMA/soinfo for one scheduler
		// turn, which is enough for its startup integrity check to kill the process.
		if i == len(libPaths)-1 && handle != 0 {
			hr, cleanupErr := UnlinkSoinfoByHandle(childPid, targetUID, libPath, handle, apiLevel)
			if cleanupErr != nil {
				logger.Warn("pre-release payload cleanup failed (non-fatal)", "index", i, "payload", libPath, "error", cleanupErr)
			} else {
				precleaned[i] = true
				if hr.Unlinked {
					soinfoUnlinked++
				}
				vmaRangesTotal += hr.VmaRanges
				vmaHiddenTotal += hr.VmaHidden
				logger.Info("pre-release payload cleanup", "index", i, "payload", libPath, "soinfo_unlinked", hr.Unlinked, "vmas_hidden", fmt.Sprintf("%d/%d", hr.VmaHidden, hr.VmaRanges))
			}
		}

		// Ack payload i: gate=i+3 releases the stage to the next payload (or, for
		// the last one, to its final madvise + status=3 + RET).
		if err := WriteMem(childPid, childMailboxAddr+stageGateSlot, uint64Bytes(uint64(i+3))); err != nil {
			return childPid, fmt.Errorf("ack payload %d: %w", i, err)
		}
		logger.Debug("payload acked", "index", i, "slot", uint64(stageGateSlot), "value", uint64(i+3))
	}

	// Wait for the stage to finish executing. The stage writes status=3 as its
	// very last action before RET, so once we observe it the stage page is no
	// longer running. Bounded poll instead of a fixed sleep.
	var stageDoneValue uint64
	stageDoneDeadline := time.Now().Add(stageDoneTimeout)
	for time.Now().Before(stageDoneDeadline) {
		val, err := ReadMem(childPid, childMailboxAddr+16, 8)
		if err == nil && len(val) == 8 && binary.LittleEndian.Uint64(val) >= 3 {
			stageDoneValue = binary.LittleEndian.Uint64(val)
			break
		}
		time.Sleep(pollInterval)
	}
	if stageDoneValue >= 3 {
		logger.Debug("stage done", "mailbox", childMailboxAddr, "value", stageDoneValue)
	} else {
		logger.Warn("stage done signal not observed", "mailbox", childMailboxAddr)
	}
	if trapStrategy == TrapStrategyDirectStageCave && childStageCodeAddr != 0 {
		if err := WriteMem(childPid, childStageCodeAddr, codeOrigBackup); err != nil {
			logger.Warn("restore child direct stage code cave failed (non-fatal)", "child_pid", childPid, "addr", childStageCodeAddr, "error", err)
		} else {
			discardTrapPageBestEffort(childPid, childStageCodeAddr, codePatchSize, "restore child direct stage code cave")
			logger.Debug("child direct stage code cave restored", "child_pid", childPid, "addr", childStageCodeAddr)
		}
	}

	// Per-payload teardown, now that every payload is loaded: unlink each soinfo
	// from the solist and hide its VMA ranges. UnlinkSoinfo walks from the list
	// head and re-links prev->next each time, so the remaining payloads stay
	// reachable regardless of unlink order. Matches by the staged path and by
	// the dlopen-returned handle stored in bionic's soinfo, so private realpath
	// layout drift does not make unlinking brittle.
	for i, libPath := range libPaths {
		if precleaned[i] {
			logger.Debug("post-stage payload cleanup skipped: already cleaned before gate release", "index", i, "payload", libPath)
			continue
		}
		if trapStrategy == TrapStrategyDirectStageCave {
			logger.Debug("direct stage keeps payload soinfo linked; hiding payload vmas only", "index", i, "payload", libPath)
			hr := SoinfoHideResult{VmaActive: vmaHideActive}
			hidePayloadVmas(childPid, targetUID, libPath, &hr)
			vmaRangesTotal += hr.VmaRanges
			vmaHiddenTotal += hr.VmaHidden
			// 延迟 unlink：cave 早期 linker 未稳，等 app 主 so 装载完后再摘链
			// （约 +800ms，赶在 SG 首轮反篡改检查 ~1.9s 之前）。内联 sleep 保证
			// CLI 退出前完成。
			time.Sleep(800 * time.Millisecond)
			if IsProcessAlive(childPid) {
				hr2, err := UnlinkSoinfoByHandle(childPid, targetUID, libPath, payloadHandles[i], apiLevel)
				if err != nil {
					logger.Warn("delayed soinfo unlink failed (non-fatal)", "payload", libPath, "error", err)
				} else {
					if hr2.Unlinked {
						soinfoUnlinked++
					}
					logger.Info("delayed soinfo unlink done", "payload", libPath, "unlinked", hr2.Unlinked, "vmas_hidden", fmt.Sprintf("%d/%d", hr2.VmaHidden, hr2.VmaRanges))
				}
			} else {
				logger.Debug("delayed unlink skipped: child gone", "pid", childPid)
			}
			continue
		}
		hr, err := UnlinkSoinfoByHandle(childPid, targetUID, libPath, payloadHandles[i], apiLevel)
		if err != nil {
			logger.Warn("soinfo unlink failed (non-fatal)", "index", i, "payload", libPath, "error", err)
		}
		if hr.Unlinked {
			soinfoUnlinked++
		}
		vmaRangesTotal += hr.VmaRanges
		vmaHiddenTotal += hr.VmaHidden
	}

	// Hide the stage bookkeeping VMAs (when vma_hide is active). The stage has
	// already returned by now; vma_hide only delists VMAs from /proc enumeration,
	// the pages stay mapped. There are two small pieces now: RW mailbox and
	// executable stage code.
	stageHidden := false
	if VmaHideUsable() {
		stageHideNeed, stageHideOK := 1, 0
		mailboxBase := childMailboxAddr - DLOPEN_STAGE_MAILBOX_OFF
		mailboxEnd := mailboxBase + STAGE_REGION_SIZE
		if err := hideProcessVma(childPid, targetUID, mailboxBase, mailboxEnd, "stage-mailbox"); err != nil {
			logger.Warn("stage mailbox vma_hide failed (non-fatal)", "error", err)
		} else {
			stageHideOK++
			logger.Info("stage mailbox vma hidden", "stage_base", mailboxBase, "stage_end", mailboxEnd)
		}
		if childStageCodeAddr != 0 && trapStrategy != TrapStrategyDirectStageCave {
			stageHideNeed++
			stageCodeEnd := childStageCodeAddr + DLOPEN_STAGE_SIZE
			if err := hideProcessVma(childPid, targetUID, childStageCodeAddr, stageCodeEnd, "stage-code"); err != nil {
				logger.Warn("stage code vma_hide failed (non-fatal)", "error", err, "stage_code", childStageCodeAddr)
			} else {
				stageHideOK++
				logger.Info("stage code vma hidden", "stage_base", childStageCodeAddr, "stage_end", stageCodeEnd)
			}
		}
		stageHidden = stageHideOK == stageHideNeed
	}

	// Every payload is dlopen'd by now (the mapping persists independently of the
	// file), so the on-disk sandbox copies are pure forensic residue — remove them.
	// A crash before this point is covered by the failure-path cleanup in main.go.
	for _, p := range libPaths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			logger.Debug("staged payload remove failed", "path", p, "error", err)
		}
	}

	// Honest terminal status. "cloaked" is reserved for a run where every required
	// hide step actually succeeded; otherwise we report "loaded" and spell out what
	// is still visible, so a degraded run is never mistaken for full stealth — and
	// --vma-hide=never (which hides nothing by design) is never labelled cloaked.
	allUnlinked := soinfoUnlinked == len(libPaths)
	payloadsHidden := vmaRangesTotal > 0 && vmaHiddenTotal == vmaRangesTotal
	fullyHidden := VmaHideUsable() && allUnlinked && payloadsHidden && stageHidden
	status := []any{
		"child_pid", childPid,
		"payloads", len(libPaths),
		"uid", targetUID,
		"soinfo_unlinked", fmt.Sprintf("%d/%d", soinfoUnlinked, len(libPaths)),
		"vma_hide", VmaHideUsable(),
		"payload_vmas", fmt.Sprintf("%d/%d", vmaHiddenTotal, vmaRangesTotal),
		"stage_hidden", stageHidden,
		"elapsed_ms", time.Since(startedAt).Milliseconds(),
	}
	switch {
	case fullyHidden:
		logger.Info("cloaked", status...)
	case !VmaHideUsable():
		logger.Info("loaded — vma_hide inactive, payload visible in /proc/maps", status...)
	case VmaHideStrict():
		// Operator demanded hiding (--vma-hide=always) but it did not fully take.
		logger.Error("loaded but NOT fully hidden despite --vma-hide=always", status...)
	default:
		logger.Warn("loaded — degraded hiding (partially visible)", status...)
	}
	return childPid, nil
}
