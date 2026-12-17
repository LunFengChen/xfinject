package spawn

import (
	"os"
	"testing"

	"github.com/LunFengChen/xfinject/internal/elfx"
	"github.com/LunFengChen/xfinject/internal/shellcode"
)

func TestPickCodeCaveSymbol(t *testing.T) {
	trap := "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring"
	small := elfx.NamedSymbol{Name: "small_fn", Size: 256}
	mid := elfx.NamedSymbol{Name: "mid_fn", Size: 7360}
	big := elfx.NamedSymbol{Name: "big_fn", Size: 10052}
	minSize := uint64(shellcode.CAVE_SIZE)
	exclude := map[string]bool{trap: true}

	got, sz, err := PickCodeCaveSymbol([]elfx.NamedSymbol{
		{Name: trap, Size: 20000},
		small, mid, big,
	}, minSize, exclude)
	if err != nil || got != big.Name || sz != big.Size {
		t.Fatalf("prefer largest non-trap function: got %q sz=%d err=%v", got, sz, err)
	}

	got, sz, err = PickCodeCaveSymbol([]elfx.NamedSymbol{small, mid}, minSize, exclude)
	if err != nil || got != mid.Name || sz != mid.Size {
		t.Fatalf("android 10 sized function: got %q sz=%d err=%v", got, sz, err)
	}

	if _, _, err := PickCodeCaveSymbol(nil, minSize, exclude); err == nil {
		t.Fatal("expected missing cave error")
	}

	if _, _, err := PickCodeCaveSymbol([]elfx.NamedSymbol{small, {Name: trap, Size: 20000}}, minSize, exclude); err == nil {
		t.Fatal("expected too-small cave error")
	}
}

func TestPickStartVmSymbol(t *testing.T) {
	oneBool := "_ZN7android14AndroidRuntime7startVmEPP7_JavaVMPP7_JNIEnvb"
	twoBool := "_ZN7android14AndroidRuntime7startVmEPP7_JavaVMPP7_JNIEnvbb"
	other := elfx.NamedSymbol{Name: "_Z34register_android_media_AudioSystemP7_JNIEnv", Size: 20000}
	wrongClass := elfx.NamedSymbol{Name: "_ZN7android7Runtime7startVmEPP7_JavaVMPP7_JNIEnvb", Size: 20000}
	minSize := uint64(shellcode.CAVE_SIZE)

	got := FilterStartVmSymbols([]elfx.NamedSymbol{
		{Name: oneBool, Size: 7360},
		other,
		wrongClass,
		{Name: twoBool, Size: 10052},
	})
	if len(got) != 2 {
		t.Fatalf("token filter: got %d want 2", len(got))
	}

	name, sz, ok := PickStartVmSymbol([]elfx.NamedSymbol{
		{Name: oneBool, Size: 7360},
		other,
		{Name: twoBool, Size: 10052},
	}, minSize, nil)
	if !ok || name != twoBool || sz != 10052 {
		t.Fatalf("largest matching startVm: got %q sz=%d ok=%v", name, sz, ok)
	}

	name, sz, ok = PickStartVmSymbol([]elfx.NamedSymbol{
		{Name: oneBool, Size: 7360},
		other,
		wrongClass,
	}, minSize, nil)
	if !ok || name != oneBool || sz != 7360 {
		t.Fatalf("android 10 startVm over larger non-AndroidRuntime: got %q sz=%d ok=%v", name, sz, ok)
	}

	if _, _, ok := PickStartVmSymbol([]elfx.NamedSymbol{other, wrongClass}, minSize, nil); ok {
		t.Fatal("JNIEnv-only or missing AndroidRuntime should miss")
	}

	if _, _, ok := PickStartVmSymbol([]elfx.NamedSymbol{
		{Name: oneBool, Size: 256},
		other,
	}, minSize, nil); ok {
		t.Fatal("too-small startVm should miss")
	}
}

func TestAndroid10LibandroidRuntimeTrapSelection(t *testing.T) {
	libPath := os.Getenv("XFINJECT_LIBANDROID_RUNTIME")
	if libPath == "" {
		libPath = "/tmp/xfinject-a10/libandroid_runtime.so"
	}
	if _, err := os.Stat(libPath); err != nil {
		t.Skip("android 10 libandroid_runtime.so fixture not present")
	}
	const trap = "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring"
	size, err := elfx.FindSymbolSize(libPath, trap)
	if err != nil {
		t.Fatal(err)
	}
	if size != 256 {
		t.Fatalf("pixel4 A10 setArgV0 size=%d want 256", size)
	}
	if err := ValidateSetArgV0Size(size); err != nil {
		t.Fatalf("A10 setArgV0=256 must accept a 4-byte branch: %v", err)
	}
	cave, caveSize, fallback, err := ResolveStageCodeCave(libPath, uint64(shellcode.CAVE_SIZE), trap)
	if err != nil || fallback || caveSize < uint64(shellcode.CAVE_SIZE) {
		t.Fatalf("A10 cave: name=%s size=%d fallback=%v err=%v", cave, caveSize, fallback, err)
	}
	want := "_ZN7android14AndroidRuntime7startVmEPP7_JavaVMPP7_JNIEnvb"
	if cave != want {
		t.Fatalf("A10 cave should be one-bool startVm, got %s", cave)
	}
}

func TestValidateSetArgV0Size(t *testing.T) {
	if err := ValidateSetArgV0Size(256); err != nil {
		t.Fatalf("android 10 sized hook: %v", err)
	}
	if err := ValidateSetArgV0Size(8); err != nil {
		t.Fatalf("tiny hook still uses cave: %v", err)
	}
	if err := ValidateSetArgV0Size(4); err != nil {
		t.Fatalf("exact 4-byte hook: %v", err)
	}
	if err := ValidateSetArgV0Size(0); err != nil {
		t.Fatalf("unknown size should continue: %v", err)
	}
	if err := ValidateSetArgV0Size(2); err == nil {
		t.Fatal("expected error for symbol smaller than a 4-byte branch")
	}
}

func TestClassifyStageChild(t *testing.T) {
	pkg := "com.zhihu.android"
	uid := 10235

	got, reason := ClassifyChild(pkg, "", pkg, true, uid, true, uid)
	if got != ChildAccept || reason != "name-and-uid" {
		t.Fatalf("main process: got %v %s", got, reason)
	}
	got, reason = ClassifyChild(pkg, "", pkg+":push", true, uid, true, uid)
	if got != ChildReject || reason != "name-mismatch" {
		t.Fatalf("default rejects subprocess: got %v %s", got, reason)
	}
	got, reason = ClassifyChild(pkg, pkg+":push", pkg+":push", true, uid, true, uid)
	if got != ChildAccept || reason != "name-and-uid" {
		t.Fatalf("process-name accepts subprocess: got %v %s", got, reason)
	}
	got, reason = ClassifyChild(pkg, "", "com.google.euiccpixel", true, uid, true, uid)
	if got != ChildReject || reason != "name-mismatch" {
		t.Fatalf("shared uid false positive: got %v %s", got, reason)
	}
	got, reason = ClassifyChild(pkg, "", "", false, uid, true, uid)
	if got != ChildAccept || reason != "uid-fallback" {
		t.Fatalf("protected argv0 still accepts by uid: got %v %s", got, reason)
	}
	got, reason = ClassifyChild(pkg, pkg+":push", "", false, uid, true, uid)
	if got != ChildWait || reason != "waiting-process-name" {
		t.Fatalf("explicit process-name waits for argv0: got %v %s", got, reason)
	}
	got, reason = ClassifyChild(pkg, "", pkg, true, uid+1, true, uid)
	if got != ChildReject || reason != "uid-mismatch" {
		t.Fatalf("wrong uid: got %v %s", got, reason)
	}
}
