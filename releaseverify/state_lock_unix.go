//go:build darwin || linux

package releaseverify

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

func lockStore(f *os.File) error {
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("store already open or locking unavailable: %w", err)
	}
	return nil
}
