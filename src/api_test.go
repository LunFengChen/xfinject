package xfinject

import (
	"errors"
	"testing"
)

func TestChooseTrapStrategy(t *testing.T) {
	if got, _ := chooseTrapStrategy(TrapStrategyJniSetArgV0, 260); got != TrapStrategyDirectStageCave {
		t.Fatalf("small symbol selected %v, want direct-stage", got)
	}
	if got, _ := chooseTrapStrategy(TrapStrategyJniSetArgV0, 368); got != TrapStrategyJniSetArgV0 {
		t.Fatalf("full symbol selected %v, want jni-stage", got)
	}
	if got, _ := chooseTrapStrategy(TrapStrategyDirectStageCave, 160); got != TrapStrategyDirectStageCave {
		t.Fatalf("explicit direct-stage changed to %v", got)
	}
}

func TestValidateProcessSelector(t *testing.T) {
	if err := validateProcessSelector(0, "com.example:remote"); err != nil {
		t.Fatal(err)
	}
	if err := validateProcessSelector(1234, "com.example:remote"); err == nil {
		t.Fatal("expected mutually exclusive selector error")
	}
	if err := validateProcessSelector(-1, ""); err == nil {
		t.Fatal("expected negative pid error")
	}
}

func TestAttachSelectorRequiresLivePID(t *testing.T) {
	if _, err := runAttachInjector("com.example.app", 0, []string{"/tmp/lib.so"}, 35, 0, "", ""); err == nil {
		t.Fatal("expected attach backend to reject pid 0")
	}
}
func TestShouldRetryDirectStage(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "mailbox timeout",
			err:  errors.New("stage mailbox timeout (no matching child appeared)"),
			want: true,
		},
		{
			name: "stage path slot overflow",
			err:  errors.New("write stage: stage path /data/user/0/very.long.package.name/f/s too long for stub slot"),
			want: true,
		},
		{
			name: "trap symbol too small",
			err:  errors.New("trap patch size 368 exceeds symbol _Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring size 160 in /system/lib64/libandroid_runtime.so"),
			want: true,
		},
		{
			name: "other error",
			err:  errors.New("resolve dlopen failed"),
			want: false,
		},
		{
			name: "nil",
			err:  nil,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldRetryDirectStage(tt.err); got != tt.want {
				t.Fatalf("shouldRetryDirectStage(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
