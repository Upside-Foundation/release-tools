//go:build darwin || linux

package governance

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func lockMonitor(f *os.File) error {
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("monitor already open or locking unavailable: %w", err)
	}
	return nil
}
