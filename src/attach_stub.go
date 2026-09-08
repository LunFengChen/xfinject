//go:build !linux || !arm64

package xfinject

import (
	"fmt"
	"time"
)

// runAttachInjector is implemented for Android ARM64. Other hosts cannot safely
// manipulate an ARM64 target register set.
func runAttachInjector(pkgName string, targetPID int, libPaths []string, apiLevel int, waitTimeout time.Duration, autostartSymbol, autostartArg string) (int, error) {
	return 0, fmt.Errorf("native attach requires linux arm64; target pid %d is unsupported on this host", targetPID)
}
