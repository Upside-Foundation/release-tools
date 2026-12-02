//go:build !darwin && !linux

package releaseverify

import (
	"fmt"
	"os"
)

func lockStore(_ *os.File) error {
	return fmt.Errorf("durable store is supported only on Linux and macOS")
}
