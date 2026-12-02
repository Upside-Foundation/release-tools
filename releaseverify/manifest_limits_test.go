package releaseverify

import "testing"

func TestArtifactAndAggregateSizeBounds(t *testing.T) {
	// Validate advertised lengths without allocating attacker-sized payloads.
	for _, tc := range []struct {
		name    string
		lengths []int64
		valid   bool
	}{
		{"stripped-daemon-and-cli", []int64{19_988_745, 173_165_522}, true},
		{"exact-artifact-limit", []int64{MaxArtifact}, true},
		{"artifact-over-limit", []int64{MaxArtifact + 1}, false},
		{"exact-release-limit", []int64{MaxRelease / 2, MaxRelease / 2}, true},
		{"aggregate-over-limit", []int64{MaxRelease / 2, MaxRelease/2 + 1}, false},
		{"zero-length", []int64{0}, false},
		{"negative-length", []int64{-1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			a := f.m.Artifacts[0]
			f.m.Artifacts = nil
			for i, length := range tc.lengths {
				a.Name = string(rune('a' + i))
				a.Length = length
				f.m.Artifacts = append(f.m.Artifacts, a)
			}
			if err := f.m.Validate(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}
