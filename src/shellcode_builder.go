package xfinject

import (
	_ "embed"
	"encoding/binary"
	"fmt"
)

//go:embed custom_stub.bin
var customStubBin []byte

//go:embed custom_stub_direct.bin
var customStubDirectBin []byte

//go:embed stage_dlopen.bin
var stageDlopenBin []byte

// Stub + dlopen-stage protocol.
//
//  1. custom_stub (368 bytes) is patched at zygote's setArgV0. Zygote itself
//     tail-calls the real setArgV0 unchanged. Concrete children mmap a small RW
//     anonymous mailbox and enter the prepared stage image. The default stage
//     path is anonymous RWX + read because some protected apps refuse to enter an
//     app-data executable mapping this early; the host can patch one branch to
//     retry with file-backed RX when anonymous execution does not announce a
//     mailbox. The host accepts/rejects after the real setArgV0 has run.
//  2. stage_dlopen runs outside libandroid_runtime, so the injector can safely
//     restore the child's setArgV0 page without clobbering executing code.
//  3. Stage protocol: announce pid + status=1, spin until gate>=1, call REAL
//     setArgV0 once with the original JNIEnv*, then for each payload in order:
//     dlopen it, publish the handle, unlinkat the staged copy, publish
//     loaded=i+1, and spin until the injector acks gate>=i+2. After the last
//     one: madvise the CoW pages back to file-backed, status=3, return to
//     setArgV0's caller. See stage_dlopen.s for the full mailbox layout.
//
// Offsets below mirror the labels in custom_stub.s / stage_dlopen.s. If you
// edit either source, reassemble the .bin and update the constants from
// `objdump -D` of the new bin.
const (
	CUSTOM_PID_PATCH_OFF    = 0x1c
	CUSTOM_TRAP_SIZE        = 368
	DIRECT_CUSTOM_TRAP_SIZE = 0x8c

	STUB_ORIG_HOOK_OFF   = 0x134
	STUB_STAGE_MODE_OFF  = 0x70
	STUB_FILE_BRANCH     = 0x1400001a
	STUB_STAGE_PATH_OFF  = 0x13c
	STUB_STAGE_PATH_SIZE = 52

	DIRECT_STUB_ORIG_HOOK_OFF  = 0x7c
	DIRECT_STUB_STAGE_CODE_OFF = 0x84

	// DLOPEN_STAGE_SIZE is the size of the prepared RX stage file.
	DLOPEN_STAGE_SIZE = 4096
	// STAGE_REGION_SIZE is the size of the separate RW mailbox mapping that the
	// injector may hide after the stage has finished executing.
	STAGE_REGION_SIZE = 0x1000
	// Stage data-slot offsets — mirror the labels in stage_dlopen.s. Re-read
	// these from `aarch64-linux-gnu-nm -n stage.o` whenever the stage source
	// changes, since editing the code shifts every slot below it.
	DLOPEN_STAGE_DLOPEN_OFF            = 0x188
	DLOPEN_STAGE_DLSYM_OFF             = 0x190
	DLOPEN_STAGE_ORIG_HOOK_OFF         = 0x198
	DLOPEN_STAGE_COUNT_OFF             = 0x1a0
	DLOPEN_STAGE_MAILBOX_OFF           = 0x0
	DLOPEN_STAGE_MAILBOX_SIZE          = 56
	DLOPEN_STAGE_PAYLOAD_PATHS_OFF     = 0x1d8
	DLOPEN_STAGE_PAYLOAD_PATH_SIZE     = 128
	DLOPEN_STAGE_AUTOSTART_SYMBOL_OFF  = 0x9d8
	DLOPEN_STAGE_AUTOSTART_SYMBOL_SIZE = 128
	DLOPEN_STAGE_AUTOSTART_ARG_OFF     = 0xa58
	DLOPEN_STAGE_AUTOSTART_ARG_SIZE    = 256
	// DLOPEN_STAGE_MAX_PAYLOADS is the number of 128-byte path slots reserved in
	// _payload_paths (`.space 128 * 16`). Keep in sync with stage_dlopen.s.
	DLOPEN_STAGE_MAX_PAYLOADS = 16
)

// BuildDlopenStageImage patches the embedded 4 KB stage with the runtime
// addresses it needs and the staged payload paths. The stage loads libPaths in
// order, gating each one through the mailbox; libPaths[0] is loaded first.
func BuildDlopenStageImage(dlopenAddr, dlsymAddr, origHookAddr uint64, libPaths []string, autostartSymbol, autostartArg string) ([]byte, error) {
	if len(stageDlopenBin) != DLOPEN_STAGE_SIZE {
		return nil, fmt.Errorf("dlopen stage binary size mismatch: got %d want %d", len(stageDlopenBin), DLOPEN_STAGE_SIZE)
	}
	if len(libPaths) == 0 {
		return nil, fmt.Errorf("no payload paths supplied to dlopen stage")
	}
	if len(libPaths) > DLOPEN_STAGE_MAX_PAYLOADS {
		return nil, fmt.Errorf("too many payloads for dlopen stage: %d > %d", len(libPaths), DLOPEN_STAGE_MAX_PAYLOADS)
	}
	stage := make([]byte, len(stageDlopenBin))
	copy(stage, stageDlopenBin)
	binary.LittleEndian.PutUint64(stage[DLOPEN_STAGE_DLOPEN_OFF:], dlopenAddr)
	binary.LittleEndian.PutUint64(stage[DLOPEN_STAGE_DLSYM_OFF:], dlsymAddr)
	binary.LittleEndian.PutUint64(stage[DLOPEN_STAGE_ORIG_HOOK_OFF:], origHookAddr)
	binary.LittleEndian.PutUint64(stage[DLOPEN_STAGE_COUNT_OFF:], uint64(len(libPaths)))
	// Lay out one NUL-padded path per fixed-size slot; the stage indexes them as
	// _payload_paths + i*DLOPEN_STAGE_PAYLOAD_PATH_SIZE. The slots are already
	// zero from the embedded bin, so only the used bytes need copying.
	for i, libPath := range libPaths {
		if len(libPath)+1 > DLOPEN_STAGE_PAYLOAD_PATH_SIZE {
			return nil, fmt.Errorf("payload path %d too long for dlopen stage: %d > %d", i, len(libPath), DLOPEN_STAGE_PAYLOAD_PATH_SIZE-1)
		}
		off := DLOPEN_STAGE_PAYLOAD_PATHS_OFF + i*DLOPEN_STAGE_PAYLOAD_PATH_SIZE
		copy(stage[off:], []byte(libPath))
	}
	if autostartSymbol != "" {
		if len(autostartSymbol)+1 > DLOPEN_STAGE_AUTOSTART_SYMBOL_SIZE {
			return nil, fmt.Errorf("autostart symbol too long for dlopen stage: %d > %d", len(autostartSymbol), DLOPEN_STAGE_AUTOSTART_SYMBOL_SIZE-1)
		}
		copy(stage[DLOPEN_STAGE_AUTOSTART_SYMBOL_OFF:], []byte(autostartSymbol))
		if len(autostartArg)+1 > DLOPEN_STAGE_AUTOSTART_ARG_SIZE {
			return nil, fmt.Errorf("autostart arg too long for dlopen stage: %d > %d", len(autostartArg), DLOPEN_STAGE_AUTOSTART_ARG_SIZE-1)
		}
		copy(stage[DLOPEN_STAGE_AUTOSTART_ARG_OFF:], []byte(autostartArg))
	}
	return stage, nil
}

// BuildStubShellcode patches the embedded 368-byte stub with the zygote pid,
// original setArgV0 address for zygote passthrough, and short stage file path.
// targetUID is intentionally not consumed by the stub; concrete process
// selection happens in the host after the child has run the real setArgV0.
type StubStageMode int

const (
	StubStageAutoAnonFirst StubStageMode = iota
	StubStageFileFirst
)

func BuildBranchInstruction(from, to uint64) (uint32, error) {
	diff := int64(to) - int64(from)
	if diff%4 != 0 {
		return 0, fmt.Errorf("branch target is not 4-byte aligned: from=0x%x to=0x%x", from, to)
	}
	imm := diff / 4
	if imm < -(1<<25) || imm >= (1<<25) {
		return 0, fmt.Errorf("branch target out of range: from=0x%x to=0x%x", from, to)
	}
	return 0x14000000 | (uint32(imm) & 0x03ffffff), nil
}

func BuildStubShellcode(zygotePid int, origHookAddr uint64, stagePath string, targetUID int) ([]byte, error) {
	return BuildStubShellcodeWithMode(zygotePid, origHookAddr, stagePath, targetUID, StubStageAutoAnonFirst)
}

func BuildStubShellcodeWithMode(zygotePid int, origHookAddr uint64, stagePath string, targetUID int, mode StubStageMode) ([]byte, error) {
	_ = targetUID
	if len(customStubBin) != CUSTOM_TRAP_SIZE {
		return nil, fmt.Errorf("custom stub binary size mismatch: got %d want %d", len(customStubBin), CUSTOM_TRAP_SIZE)
	}
	if len(stagePath)+1 > STUB_STAGE_PATH_SIZE {
		return nil, fmt.Errorf("stage path too long for stub path slot: %d > %d", len(stagePath), STUB_STAGE_PATH_SIZE-1)
	}
	trap := make([]byte, len(customStubBin))
	copy(trap, customStubBin)
	binary.LittleEndian.PutUint32(trap[CUSTOM_PID_PATCH_OFF:], 0x52800001|(uint32(zygotePid&0xffff)<<5))
	if mode == StubStageFileFirst {
		binary.LittleEndian.PutUint32(trap[STUB_STAGE_MODE_OFF:], STUB_FILE_BRANCH)
	}
	binary.LittleEndian.PutUint64(trap[STUB_ORIG_HOOK_OFF:], origHookAddr)
	for i := range STUB_STAGE_PATH_SIZE {
		trap[STUB_STAGE_PATH_OFF+i] = 0
	}
	copy(trap[STUB_STAGE_PATH_OFF:], []byte(stagePath))
	return trap, nil
}

func BuildDirectStageStubShellcode(zygotePid int, origHookAddr uint64, stageCodeAddr uint64) ([]byte, error) {
	if len(customStubDirectBin) != CUSTOM_TRAP_SIZE {
		return nil, fmt.Errorf("direct custom stub binary size mismatch: got %d want %d", len(customStubDirectBin), CUSTOM_TRAP_SIZE)
	}
	if DIRECT_CUSTOM_TRAP_SIZE > len(customStubDirectBin) {
		return nil, fmt.Errorf("direct custom stub compact size mismatch: got %d want <= %d", DIRECT_CUSTOM_TRAP_SIZE, len(customStubDirectBin))
	}
	trap := make([]byte, DIRECT_CUSTOM_TRAP_SIZE)
	copy(trap, customStubDirectBin[:DIRECT_CUSTOM_TRAP_SIZE])
	binary.LittleEndian.PutUint32(trap[CUSTOM_PID_PATCH_OFF:], 0x52800001|(uint32(zygotePid&0xffff)<<5))
	binary.LittleEndian.PutUint64(trap[DIRECT_STUB_ORIG_HOOK_OFF:], origHookAddr)
	binary.LittleEndian.PutUint64(trap[DIRECT_STUB_STAGE_CODE_OFF:], stageCodeAddr)
	return trap, nil
}
