//go:build darwin || linux

package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

func lockPublication(f *os.File) error {
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("publication coordinator already open or locking unavailable: %w", err)
	}
	return nil
}
