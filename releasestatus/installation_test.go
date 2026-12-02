package releasestatus

import (
	"strings"
	"testing"
)

func testInstallation() Installation {
	return Installation{
		Schema: InstallationSchema,
		Scope:  Scope{"localnet", "upside_61879-1", "main"},
		Artifacts: []InstalledArtifact{
			{Component{"cli", strings.Repeat("a", 64), strings.Repeat("b", 64)}, "bin/upside", 123},
			{Component{"daemon", strings.Repeat("a", 64), strings.Repeat("c", 64)}, "bin/upsided", 456},
		},
	}
}

func TestInstallationRequiresExactPinnedReceipt(t *testing.T) {
	i := testInstallation()
	raw, err := Canonical(i)
	if err != nil {
		t.Fatal(err)
	}
	pin := Digest(raw)
	parsed, err := ParseInstallation(raw, pin)
	if err != nil || parsed.Scope != i.Scope || len(parsed.Artifacts) != 2 {
		t.Fatalf("valid installation: %v", err)
	}
	i.Artifacts[0].Component.ArtifactSHA256 = strings.Repeat("d", 64)
	replacement, _ := Canonical(i)
	if _, err := ParseInstallation(replacement, pin); err == nil {
		t.Fatal("accepted a changed artifact identity under the old receipt pin")
	}
	for _, invalidPin := range []string{"", strings.ToUpper(pin), strings.Repeat("0", 64), pin[:63]} {
		if _, err := ParseInstallation(raw, invalidPin); err == nil {
			t.Fatal("accepted an invalid or mismatched receipt pin")
		}
	}
}

func TestArtifactReceiptCannotEnrollCombinedRuntime(t *testing.T) {
	i := testInstallation()
	i.Schema = ArtifactInstallationSchema
	i.Artifacts = i.Artifacts[:1]
	if err := i.ValidateArtifacts(); err != nil {
		t.Fatal(err)
	}
	raw, _ := Canonical(i)
	if _, err := ParseInstallation(raw, Digest(raw)); err == nil {
		t.Fatal("component receipt enrolled combined runtime")
	}
	i.Artifacts[0].Path = "../escape"
	if err := i.ValidateArtifacts(); err == nil {
		t.Fatal("artifact receipt accepted traversal")
	}
}

func TestInstallationRejectsUnsafePathsAndAmbiguousIdentities(t *testing.T) {
	cases := map[string]func(*Installation){
		"absolute path":           func(i *Installation) { i.Artifacts[0].Path = "/bin/upside" },
		"parent traversal":        func(i *Installation) { i.Artifacts[0].Path = "../upside" },
		"nested traversal":        func(i *Installation) { i.Artifacts[0].Path = "bin/../../upside" },
		"noncanonical path":       func(i *Installation) { i.Artifacts[0].Path = "bin/./upside" },
		"double separator":        func(i *Installation) { i.Artifacts[0].Path = "bin//upside" },
		"backslash":               func(i *Installation) { i.Artifacts[0].Path = `bin\upside` },
		"nul":                     func(i *Installation) { i.Artifacts[0].Path = "bin/upside\x00" },
		"empty path":              func(i *Installation) { i.Artifacts[0].Path = "" },
		"current directory":       func(i *Installation) { i.Artifacts[0].Path = "." },
		"duplicate path":          func(i *Installation) { i.Artifacts[1].Path = i.Artifacts[0].Path },
		"duplicate component":     func(i *Installation) { i.Artifacts[1].Component.Name = "cli" },
		"unsorted components":     func(i *Installation) { i.Artifacts[0], i.Artifacts[1] = i.Artifacts[1], i.Artifacts[0] },
		"missing cli":             func(i *Installation) { i.Artifacts[0].Component.Name = "addon" },
		"missing daemon":          func(i *Installation) { i.Artifacts[1].Component.Name = "judge" },
		"only cli":                func(i *Installation) { i.Artifacts = i.Artifacts[:1] },
		"zero size":               func(i *Installation) { i.Artifacts[0].Length = 0 },
		"negative size":           func(i *Installation) { i.Artifacts[0].Length = -1 },
		"oversized artifact":      func(i *Installation) { i.Artifacts[0].Length = (512 << 20) + 1 },
		"missing artifact digest": func(i *Installation) { i.Artifacts[0].Component.ArtifactSHA256 = "" },
		"missing manifest digest": func(i *Installation) { i.Artifacts[0].Component.ManifestSHA256 = "" },
		"wrong schema":            func(i *Installation) { i.Schema = AuthoritySchema },
		"unknown channel":         func(i *Installation) { i.Scope.Channel = "unknown" },
		"empty deployment":        func(i *Installation) { i.Scope.Deployment = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			i := testInstallation()
			mutate(&i)
			raw, err := Canonical(i)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseInstallation(raw, Digest(raw)); err == nil {
				t.Fatal("accepted an unsafe installation despite a matching receipt pin")
			}
		})
	}
}

func TestInstallationRejectsAmbiguousEncodingEvenWithMatchingPin(t *testing.T) {
	raw, _ := Canonical(testInstallation())
	cases := [][]byte{
		append(append([]byte{}, raw...), '\n'),
		append(append([]byte{}, raw...), raw...),
		[]byte(strings.Replace(string(raw), `"schema":`, `"Schema":`, 1)),
		[]byte(strings.Replace(string(raw), `"length":123`, `"length":1,"length":123`, 1)),
		[]byte(strings.Replace(string(raw), `"length":123`, `"length":123.0`, 1)),
		[]byte(strings.Replace(string(raw), `"schema":`, `"extra":true,"schema":`, 1)),
		make([]byte, MaxDocument+1),
	}
	for _, bad := range cases {
		if _, err := ParseInstallation(bad, Digest(bad)); err == nil {
			t.Fatal("accepted ambiguous or oversized receipt encoding")
		}
	}
}
