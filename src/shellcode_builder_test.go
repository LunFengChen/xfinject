package xfinject

import (
	"encoding/binary"
	"testing"
)

func TestBuildStubShellcodePatchesABISlots(t *testing.T) {
	const (
		zygotePID = 1234
		targetUID = 10257
		origHook  = 0x7112345678
		stagePath = "/data/user/0/a.b/f/s"
	)
	trap, err := BuildStubShellcode(zygotePID, origHook, stagePath, targetUID)
	if err != nil {
		t.Fatalf("BuildStubShellcode: %v", err)
	}
	if len(trap) != CUSTOM_TRAP_SIZE {
		t.Fatalf("trap size = %d, want %d", len(trap), CUSTOM_TRAP_SIZE)
	}
	if got := binary.LittleEndian.Uint32(trap[CUSTOM_PID_PATCH_OFF:]); got != 0x52800001|(uint32(zygotePID&0xffff)<<5) {
		t.Fatalf("zygote pid patch = %#x", got)
	}
	if got := binary.LittleEndian.Uint64(trap[STUB_ORIG_HOOK_OFF:]); got != origHook {
		t.Fatalf("orig hook patch = %#x", got)
	}
	if got := string(trap[STUB_STAGE_PATH_OFF : STUB_STAGE_PATH_OFF+len(stagePath)]); got != stagePath {
		t.Fatalf("stage path patch = %q", got)
	}
	if trap[STUB_STAGE_PATH_OFF+len(stagePath)] != 0 {
		t.Fatal("stage path is not NUL-terminated")
	}
	if got := binary.LittleEndian.Uint32(trap[STUB_STAGE_MODE_OFF:]); got == STUB_FILE_BRANCH {
		t.Fatalf("default stub unexpectedly patched to file-first branch: %#x", got)
	}
}

func TestBuildStubShellcodeCanPatchFileBackedStageMode(t *testing.T) {
	trap, err := BuildStubShellcodeWithMode(1234, 0x7112345678, "/data/user/0/a.b/f/s", 10257, StubStageFileFirst)
	if err != nil {
		t.Fatalf("BuildStubShellcodeWithMode(file-first): %v", err)
	}
	if got := binary.LittleEndian.Uint32(trap[STUB_STAGE_MODE_OFF:]); got != STUB_FILE_BRANCH {
		t.Fatalf("file-first branch patch = %#x, want %#x", got, STUB_FILE_BRANCH)
	}
}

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

func TestBuildDirectStageStubShellcode(t *testing.T) {
	const (
		zygotePID = 1234
		origHook  = 0x7112345678
		stageCode = 0x7120000000
	)
	trap, err := BuildDirectStageStubShellcode(zygotePID, origHook, stageCode)
	if err != nil {
		t.Fatalf("BuildDirectStageStubShellcode: %v", err)
	}
	if len(trap) != DIRECT_CUSTOM_TRAP_SIZE {
		t.Fatalf("direct trap size = %d, want %d", len(trap), DIRECT_CUSTOM_TRAP_SIZE)
	}
	if got := binary.LittleEndian.Uint64(trap[DIRECT_STUB_ORIG_HOOK_OFF:]); got != origHook {
		t.Fatalf("direct orig hook patch = %#x", got)
	}
	if got := binary.LittleEndian.Uint64(trap[DIRECT_STUB_STAGE_CODE_OFF:]); got != stageCode {
		t.Fatalf("direct stage code patch = %#x", got)
	}
}
