package shellcode

import (
	"encoding/binary"
	"testing"
)

func TestBuildBranchInstruction(t *testing.T) {
	got, err := BuildBranchInstruction(0x1000, 0x1100)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x14000040 {
		t.Fatalf("branch forward = %#x", got)
	}
	got, err = BuildBranchInstruction(0x1100, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x17ffffc0 {
		t.Fatalf("branch backward = %#x", got)
	}
}

func TestBuildCaveStubShellcode(t *testing.T) {
	const (
		zygotePID = 1234
		origHook  = 0x7112345678
		stageCode = 0x7120000000
	)
	trap, err := BuildCaveStubShellcode(zygotePID, origHook, stageCode)
	if err != nil {
		t.Fatalf("BuildCaveStubShellcode: %v", err)
	}
	if len(trap) != CAVE_STUB_SIZE {
		t.Fatalf("cave stub size = %d, want %d", len(trap), CAVE_STUB_SIZE)
	}
	if got := binary.LittleEndian.Uint64(trap[CAVE_STUB_ORIG_HOOK_OFF:]); got != origHook {
		t.Fatalf("orig hook patch = %#x", got)
	}
	if got := binary.LittleEndian.Uint64(trap[CAVE_STUB_STAGE_CODE_OFF:]); got != stageCode {
		t.Fatalf("stage code patch = %#x", got)
	}
}

func TestCaveLayoutFitsStartVm(t *testing.T) {
	if CAVE_STAGE_OFF < CAVE_STUB_SIZE {
		t.Fatalf("cave stage overlaps compact stub: off=%d stub=%d", CAVE_STAGE_OFF, CAVE_STUB_SIZE)
	}
	if CAVE_SIZE != CAVE_STAGE_OFF+DLOPEN_STAGE_SIZE {
		t.Fatalf("cave size = %d", CAVE_SIZE)
	}
	insn, err := BuildBranchInstruction(0x7e2ff5457c, 0x7e2fea3228)
	if err != nil {
		t.Fatal(err)
	}
	if insn&0xfc000000 != 0x14000000 {
		t.Fatalf("not an unconditional B: %#x", insn)
	}
}
