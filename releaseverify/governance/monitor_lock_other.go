//go:build !darwin && !linux

package governance

import (
	"fmt"
	"os"
)

func lockMonitor(_ *os.File) error {
	return fmt.Errorf("durable monitor requires Linux or macOS process locks")
}
