package spawn

import (
	"bytes"
	"fmt"
	"os"

	"github.com/LunFengChen/xfinject/internal/elfx"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/mem"
	"github.com/LunFengChen/xfinject/internal/procfs"
	"github.com/LunFengChen/xfinject/internal/shellcode"
)

func installTrap(zygotePid int, libPaths []string, autostartSymbol, autostartArg string) (*installedTrap, error) {
	const libAndroidPath = "/system/lib64/libandroid_runtime.so"
	const jniSetArgV0Symbol = "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring"

	trapSymbol := jniSetArgV0Symbol
	trapPatchSize := 4
	codePatchSize := shellcode.CAVE_SIZE
	trapSymbolSize, trapSymbolSizeErr := elfx.FindSymbolSize(libAndroidPath, trapSymbol)
	if trapSymbolSizeErr == nil {
		if err := ValidateSetArgV0Size(trapSymbolSize); err != nil {
			return nil, err
		}
	} else {
		logx.L.Debug("setArgV0 symbol size unavailable; continuing",
			"symbol", trapSymbol, "error", trapSymbolSizeErr)
	}
	codeSymbol, caveSize, caveFallback, caveErr := ResolveStageCodeCave(libAndroidPath, uint64(shellcode.CAVE_SIZE), trapSymbol)
	if caveErr != nil {
		return nil, caveErr
	}
	if caveFallback {
		logx.L.Warn("startVm unavailable, using largest function",
			"symbol", codeSymbol, "symbol_size", caveSize)
	}

	codeSymbolSize, codeSymbolSizeErr := elfx.FindSymbolSize(libAndroidPath, codeSymbol)
	trapAddr, err := elfx.FindSymbolAddress(zygotePid, libAndroidPath, "libandroid_runtime.so", trapSymbol)
	if err != nil {
		return nil, fmt.Errorf("resolve trap symbol %s: %w", trapSymbol, err)
	}
	codeAddr, err := elfx.FindSymbolAddress(zygotePid, libAndroidPath, "libandroid_runtime.so", codeSymbol)
	if err != nil {
		return nil, fmt.Errorf("resolve cave symbol %s: %w", codeSymbol, err)
	}
	logx.L.Debug("resolved trap symbols",
		"pid", zygotePid, "trap_symbol", trapSymbol, "trap_addr", trapAddr,
		"trap_symbol_size", trapSymbolSize, "trap_symbol_size_error", trapSymbolSizeErr,
		"trap_patch_size", trapPatchSize, "code_symbol", codeSymbol, "code_addr", codeAddr,
		"code_symbol_size", codeSymbolSize, "code_symbol_size_error", codeSymbolSizeErr,
		"code_patch_size", codePatchSize, "path", libAndroidPath)

	// Probe the actual runtime VMAs before any write. ELF st_size describes the
	// function boundary; maps capacity describes only the contiguous mapped bytes
	// available to the address. Logging both makes Android-version failures clear.
	zygoteRanges, mapsErr := procfs.ParseMaps(zygotePid)
	if mapsErr != nil {
		logx.L.Debug("parse zygote maps failed", "pid", zygotePid, "error", mapsErr)
	} else {
		logRuntimeCapacity := func(kind, symbol string, addr uint64, symbolSize uint64, required int) {
			r, ok := procfs.FindMapRangeContaining(zygoteRanges, addr)
			if !ok {
				logx.L.Error("runtime address is not mapped", "kind", kind,
					"symbol", symbol, "addr", addr, "symbol_size", symbolSize,
					"required_size", required)
				return
			}
			capacity := procfs.MapCapacityFrom(r, addr)
			logx.L.Debug("runtime VMA capacity", "kind", kind, "symbol", symbol,
				"addr", addr, "symbol_size", symbolSize, "required_size", required,
				"map_start", r.Start, "map_end", r.End, "map_capacity", capacity,
				"map_fits", capacity >= uint64(required), "perms", r.Perms, "path", r.Path,
				"map_offset", r.Offset, "addr_file_offset", r.Offset+(addr-r.Start))
		}
		logRuntimeCapacity("trap", trapSymbol, trapAddr, trapSymbolSize, trapPatchSize)
		logRuntimeCapacity("cave", codeSymbol, codeAddr, codeSymbolSize, codePatchSize)
	}

	libAndroidBytes, err := os.ReadFile(libAndroidPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", libAndroidPath, err)
	}

	trapOff, err := elfx.FindSymbolOffset(libAndroidPath, trapSymbol)
	if err != nil {
		return nil, fmt.Errorf("resolve trap symbol offset: %w", err)
	}
	if trapSymbolSize > 0 && trapSymbolSize < uint64(trapPatchSize) {
		return nil, fmt.Errorf("trap patch size %d exceeds symbol %s size %d in %s", trapPatchSize, trapSymbol, trapSymbolSize, libAndroidPath)
	}
	codeOff, err := elfx.FindSymbolOffset(libAndroidPath, codeSymbol)
	if err != nil {
		return nil, fmt.Errorf("resolve code symbol offset: %w", err)
	}
	if codeSymbolSize > 0 && codeSymbolSize < uint64(codePatchSize) {
		return nil, fmt.Errorf("code patch size %d exceeds code symbol %s size %d in %s", codePatchSize, codeSymbol, codeSymbolSize, libAndroidPath)
	}
	trapHealSize := trapPatchSize
	if trapSymbolSize > uint64(trapPatchSize) {
		trapHealSize = int(trapSymbolSize)
	}
	if int(trapOff)+trapHealSize > len(libAndroidBytes) {
		return nil, fmt.Errorf("trap offset %d+%d exceeds %s size %d",
			trapOff, trapHealSize, libAndroidPath, len(libAndroidBytes))
	}
	if int(codeOff)+codePatchSize > len(libAndroidBytes) {
		return nil, fmt.Errorf("code offset %d+%d exceeds %s size %d",
			codeOff, codePatchSize, libAndroidPath, len(libAndroidBytes))
	}
	trapDiskBytes := libAndroidBytes[trapOff : int(trapOff)+trapHealSize]
	codeDiskBytes := libAndroidBytes[codeOff : int(codeOff)+codePatchSize]

	trapLive, err := mem.ReadMem(zygotePid, trapAddr, trapHealSize)
	if err != nil || len(trapLive) != trapHealSize {
		return nil, fmt.Errorf("read trap bytes: len=%d err=%w", len(trapLive), err)
	}
	codeOrigBackup, err := mem.ReadMem(zygotePid, codeAddr, codePatchSize)
	if err != nil || len(codeOrigBackup) != codePatchSize {
		return nil, fmt.Errorf("read code cave bytes: len=%d err=%w", len(codeOrigBackup), err)
	}
	logx.L.Debug("original bytes captured", "trap_addr", trapAddr, "trap_size", trapPatchSize,
		"trap_heal_size", trapHealSize, "code_addr", codeAddr, "code_size", len(codeOrigBackup),
		"trap_matches_disk", bytes.Equal(trapLive, trapDiskBytes),
		"code_matches_disk", bytes.Equal(codeOrigBackup, codeDiskBytes))
	if !bytes.Equal(trapLive, trapDiskBytes) {
		logx.L.Warn("zygote trap differs from on-disk; self-healing before injection",
			"addr", trapAddr, "size", trapHealSize, "symbol", trapSymbol)
		if err := mem.WriteMem(zygotePid, trapAddr, trapDiskBytes); err != nil {
			return nil, fmt.Errorf("self-heal write: %w", err)
		}
		verify, err := mem.ReadMem(zygotePid, trapAddr, trapHealSize)
		if err != nil || !bytes.Equal(verify, trapDiskBytes) {
			return nil, fmt.Errorf("self-heal verify failed: trap bytes still differ from disk")
		}
		logx.L.Debug("zygote trap self-healed from disk", "addr", trapAddr, "size", trapHealSize)
		trapLive = trapDiskBytes
	}
	trapOrigBackup := trapLive[:trapPatchSize]
	if !bytes.Equal(codeOrigBackup, codeDiskBytes) {
		logx.L.Warn("zygote code cave differs from on-disk; self-healing before injection",
			"addr", codeAddr, "size", codePatchSize, "symbol", codeSymbol)
		if err := mem.WriteMem(zygotePid, codeAddr, codeDiskBytes); err != nil {
			return nil, fmt.Errorf("self-heal code cave write: %w", err)
		}
		verify, err := mem.ReadMem(zygotePid, codeAddr, codePatchSize)
		if err != nil || !bytes.Equal(verify, codeDiskBytes) {
			return nil, fmt.Errorf("self-heal verify failed: code cave bytes still differ from disk")
		}
		logx.L.Debug("zygote code cave self-healed from disk", "addr", codeAddr)
		codeOrigBackup = codeDiskBytes
	}
	mem.DiscardTrapPageBestEffort(zygotePid, trapAddr, trapPatchSize, "pre-injection self-heal trap")
	mem.DiscardTrapPageBestEffort(zygotePid, codeAddr, codePatchSize, "pre-injection self-heal code cave")

	linkerBase, err := procfs.GetModuleBase(zygotePid, "linker64")
	if err != nil {
		return nil, fmt.Errorf("linker64 base: %w", err)
	}
	const linkerPath = "/system/bin/linker64"
	dlopenOff, err := elfx.FindSymbolOffset(linkerPath, "__loader_dlopen")
	if err != nil {
		return nil, fmt.Errorf("resolve __loader_dlopen: %w", err)
	}
	dlopenAddr := linkerBase + dlopenOff
	logx.L.Debug("resolved symbol", "symbol", "__loader_dlopen", "addr", dlopenAddr, "path", linkerPath)

	var dlsymAddr uint64
	if autostartSymbol != "" {
		dlsymName := "dlsym"
		dlsymOff, err := elfx.FindSymbolOffset(linkerPath, dlsymName)
		if err != nil {
			dlsymName = "__loader_dlsym"
			dlsymOff, err = elfx.FindSymbolOffset(linkerPath, dlsymName)
			if err != nil {
				return nil, fmt.Errorf("resolve dlsym for autostart: %w", err)
			}
		}
		dlsymAddr = linkerBase + dlsymOff
		logx.L.Debug("resolved symbol", "symbol", dlsymName, "addr", dlsymAddr, "path", linkerPath)
	}

	stageImage, err := shellcode.BuildDlopenStageImage(dlopenAddr, dlsymAddr, trapAddr, libPaths, autostartSymbol, autostartArg)
	if err != nil {
		return nil, err
	}
	stageCodeAddr := codeAddr + shellcode.CAVE_STAGE_OFF
	compactStub, stubErr := shellcode.BuildCaveStubShellcode(zygotePid, trapAddr, stageCodeAddr)
	if stubErr != nil {
		return nil, stubErr
	}
	branch, branchErr := shellcode.BuildBranchInstruction(trapAddr, codeAddr)
	if branchErr != nil {
		return nil, fmt.Errorf("build setArgV0 branch: %w", branchErr)
	}
	trapPatch := uint32Bytes(branch)
	codePatch := make([]byte, shellcode.CAVE_SIZE)
	copy(codePatch, compactStub)
	copy(codePatch[shellcode.CAVE_STAGE_OFF:], stageImage)

	prevChildren := procfs.ChildrenOf(zygotePid)
	logx.L.Debug("snapshot zygote children", "count", len(prevChildren))

	logx.L.Info("install trap",
		"addr", trapAddr, "size", len(trapPatch),
		"cave", codeSymbol, "cave_addr", codeAddr, "cave_size", len(codePatch),
		"setargv0_size", trapSymbolSize)
	if err := mem.WriteMem(zygotePid, codeAddr, codePatch); err != nil {
		return nil, fmt.Errorf("write code cave: %w", err)
	}
	if err := mem.WriteMem(zygotePid, trapAddr, trapPatch); err != nil {
		return nil, fmt.Errorf("write trap: %w", err)
	}

	t := &installedTrap{
		zygotePid:      zygotePid,
		trapAddr:       trapAddr,
		codeAddr:       codeAddr,
		trapPatchSize:  trapPatchSize,
		codePatchSize:  codePatchSize,
		trapOrigBackup: trapOrigBackup,
		codeOrigBackup: codeOrigBackup,
		trapPatch:      trapPatch,
		trapSymbol:     trapSymbol,
		codeSymbol:     codeSymbol,
		trapSymbolSize: trapSymbolSize,
		prevChildren:   prevChildren,
	}
	return t, nil
}

func (t *installedTrap) restore() {
	if t == nil || t.restored {
		return
	}
	zygotePid := t.zygotePid
	trapAddr := t.trapAddr
	codeAddr := t.codeAddr
	trapPatchSize := t.trapPatchSize
	codePatchSize := t.codePatchSize
	trapOrigBackup := t.trapOrigBackup
	codeOrigBackup := t.codeOrigBackup
	if err := mem.WriteMem(zygotePid, trapAddr, trapOrigBackup); err != nil {
		logx.L.Error("restore zygote trap WRITE failed — stub still installed; next run will self-heal",
			"addr", trapAddr, "error", err)
		return
	}
	if err := mem.WriteMem(zygotePid, codeAddr, codeOrigBackup); err != nil {
		logx.L.Error("restore zygote code cave WRITE failed — stub still installed; next run will self-heal",
			"addr", codeAddr, "error", err)
		return
	}
	after, err := mem.ReadMem(zygotePid, trapAddr, trapPatchSize)
	if err != nil {
		logx.L.Error("restore zygote trap VERIFY-READ failed",
			"addr", trapAddr, "error", err)
		return
	}
	if !bytes.Equal(after, trapOrigBackup) {
		logx.L.Error("restore zygote trap VERIFY MISMATCH — stub still installed; next run will self-heal",
			"addr", trapAddr)
		return
	}
	codeAfter, err := mem.ReadMem(zygotePid, codeAddr, codePatchSize)
	if err != nil {
		logx.L.Error("restore zygote code cave VERIFY-READ failed",
			"addr", codeAddr, "error", err)
		return
	}
	if !bytes.Equal(codeAfter, codeOrigBackup) {
		logx.L.Error("restore zygote code cave VERIFY MISMATCH — stub still installed; next run will self-heal",
			"addr", codeAddr)
		return
	}
	mem.DiscardTrapPageBestEffort(zygotePid, trapAddr, trapPatchSize, "restore zygote trap")
	mem.DiscardTrapPageBestEffort(zygotePid, codeAddr, codePatchSize, "restore zygote code cave")
	logx.L.Debug("zygote trap restored", "addr", trapAddr, "code_addr", codeAddr)
	t.restored = true
}
