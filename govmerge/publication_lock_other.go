//go:build !darwin && !linux

package main

import (
	"fmt"
	"os"
)

func lockPublication(*os.File) error {
	return fmt.Errorf("publication locking unsupported on this platform")
}
