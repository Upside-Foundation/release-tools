//go:build !linux

package installationstatus

import (
	"fmt"
	rs "github.com/Upside-Foundation/release-tools/releasestatus"
)

func observeProcess(_ int, _ rs.InstalledArtifact) (Process, error) {
	return Process{}, fmt.Errorf("process observation requires Linux")
}
