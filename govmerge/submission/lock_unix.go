//go:build darwin || linux

package submission

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

func lockFile(f *os.File) error {
	if e := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return fmt.Errorf("submission wallet outbox already open: %w", e)
	}
	return nil
}
