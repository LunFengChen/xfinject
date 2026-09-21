package shellcode

import (
	_ "embed"
	"encoding/binary"
	"fmt"
)

//go:embed cave_stub.bin
var caveStubBin []byte

//go:embed stage_dlopen.bin
var stageDlopenBin []byte

// Stub + dlopen-stage protocol.
//
//  1. setArgV0 holds a 4-byte B into an unused libandroid_runtime function.
//     That cave contains the compact stub plus the 4KiB stage. Zygote itself
//     tail-calls the real setArgV0 unchanged. Concrete children mmap a small
//     RW anonymous mailbox and BR to the stage.
//  2. stage_dlopen runs from the cave so the injector can restore the child's
//     setArgV0 page without clobbering executing code.
//  3. Stage protocol: announce pid + status=1, spin until gate>=1, call REAL
//     setArgV0 once with the original JNIEnv*, then for each payload in order:
//     dlopen it, publish the handle, unlinkat the staged copy, publish
//     loaded=i+1, and spin until the injector acks gate>=i+2. After the last
//     one: madvise the CoW pages back to file-backed, status=3, return to
//     setArgV0's caller. See asm/stage_dlopen.s for the full mailbox layout.
//
// Offsets below mirror the labels in asm/cave_stub.s / asm/stage_dlopen.s.
// If you edit either source, reassemble the .bin and update the constants
// from `objdump -D` of the new bin.
const (
	CUSTOM_PID_PATCH_OFF = 0x1c
	CAVE_STUB_SIZE       = 0x8c
	CAVE_STUB_BIN_SIZE   = 368

	CAVE_STUB_ORIG_HOOK_OFF  = 0x7c
	CAVE_STUB_STAGE_CODE_OFF = 0x84
	// Cave layout: compact stub at offset 0, 4KiB stage at +0x100.
	// setArgV0 only holds a 4-byte B.
	CAVE_STAGE_OFF = 0x100
	CAVE_SIZE      = CAVE_STAGE_OFF + DLOPEN_STAGE_SIZE

	DLOPEN_STAGE_SIZE = 4096
	// STAGE_REGION_SIZE is the size of the RW mailbox mapping.
	STAGE_REGION_SIZE = 0x1000
	// Stage data-slot offsets — mirror the labels in asm/stage_dlopen.s. Re-read
	// these from `aarch64-linux-gnu-nm -n asm/stage_dlopen.s` whenever the
	// stage source changes, since editing the code shifts every slot below it.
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
	// _payload_paths (`.space 128 * 16`). Keep in sync with asm/stage_dlopen.s.
	DLOPEN_STAGE_MAX_PAYLOADS = 16

	HandleSlot = 0
	PidSlot    = 8
	StatusSlot = 16
	GateSlot   = 24
	LoadedSlot = 32
	CodeSlot   = 40
	MagicSlot  = 48

	MailboxMagic = 0x5846494e4a454354

	StatusReady        = 1
	StatusProcessNamed = 2
	StatusDone         = 3

	GateReject  = 0
	GateRestore = 1
	GateAccept  = 2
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

func BuildCaveStubShellcode(zygotePid int, origHookAddr uint64, stageCodeAddr uint64) ([]byte, error) {
	if len(caveStubBin) != CAVE_STUB_BIN_SIZE {
		return nil, fmt.Errorf("cave stub binary size mismatch: got %d want %d", len(caveStubBin), CAVE_STUB_BIN_SIZE)
	}
	if CAVE_STUB_SIZE > len(caveStubBin) {
		return nil, fmt.Errorf("cave stub compact size mismatch: got %d want <= %d", CAVE_STUB_SIZE, len(caveStubBin))
	}
	trap := make([]byte, CAVE_STUB_SIZE)
	copy(trap, caveStubBin[:CAVE_STUB_SIZE])
	binary.LittleEndian.PutUint32(trap[CUSTOM_PID_PATCH_OFF:], 0x52800001|(uint32(zygotePid&0xffff)<<5))
	binary.LittleEndian.PutUint64(trap[CAVE_STUB_ORIG_HOOK_OFF:], origHookAddr)
	binary.LittleEndian.PutUint64(trap[CAVE_STUB_STAGE_CODE_OFF:], stageCodeAddr)
	return trap, nil
}
