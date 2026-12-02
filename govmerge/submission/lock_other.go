//go:build !darwin && !linux

package submission

import (
	"fmt"
	"os"
)

func lockFile(*os.File) error { return fmt.Errorf("outbox locking unavailable") }
