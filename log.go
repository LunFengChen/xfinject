package xfinject

import (
	"io"

	"github.com/LunFengChen/xfinject/internal/logx"
)

// SetLogFile appends logger output to path while retaining terminal output.
func SetLogFile(path string) (io.Closer, error) {
	return logx.SetLogFile(path)
}

// SetLogLevel maps a string ("debug" | "info" | "warn" | "error") to the
// underlying log level. Empty string keeps the default (info).
func SetLogLevel(level string) error {
	return logx.SetLogLevel(level)
}

// Flush drains queued log lines. The CLI calls this before exit.
func Flush() {
	logx.Flush()
}
