package xfinject

import "fmt"

func chooseTrapStrategy(requested TrapStrategy, symbolSize uint64) (TrapStrategy, error) {
	if requested == TrapStrategyDirectStageCave {
		return requested, nil
	}
	if symbolSize > 0 && symbolSize < uint64(CUSTOM_TRAP_SIZE) {
		return TrapStrategyDirectStageCave, nil
	}
	return TrapStrategyJniSetArgV0, nil
}

func validateProcessSelector(targetPID int, processName string) error {
	if targetPID < 0 {
		return fmt.Errorf("pid must be non-negative")
	}
	if targetPID > 0 && processName != "" {
		return fmt.Errorf("pid and process-name are mutually exclusive")
	}
	return nil
}
