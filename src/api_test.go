package xfinject

import (
	"errors"
	"testing"
)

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
