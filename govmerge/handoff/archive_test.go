package handoff

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func archiveFixture() (string, map[string][]byte) {
	return strings.Repeat("b", 64), map[string][]byte{"request.json": []byte("request"), "artifacts/binary": []byte("inert binary")}
}
func TestArchiveDeliveryCrashRecovery(t *testing.T) {
	id, files := archiveFixture()
	if point := os.Getenv("ARCHIVE_DELIVERY_CRASH"); point != "" {
		_, _ = archiveDelivery(os.Getenv("ARCHIVE_DELIVERY_DIR"), id, files, func(stage string) error {
			if stage == point {
				os.Exit(27)
			}
			return nil
		})
		os.Exit(1)
	}
	for _, point := range []string{"archive-marker-durable", "archive-renamed", "archive-complete"} {
		t.Run(point, func(t *testing.T) {
			dir := temp(t)
			if err := Deliver(dir, id, files); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestArchiveDeliveryCrashRecovery$")
			cmd.Env = append(os.Environ(), "ARCHIVE_DELIVERY_CRASH="+point, "ARCHIVE_DELIVERY_DIR="+dir)
			var ee *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 27 {
				t.Fatal(err)
			}
			if err := Deliver(dir, id, files); !errors.Is(err, ErrArchived) {
				t.Fatal("retired job recreated", err)
			}
			first, err := ArchiveDelivery(dir, id, files)
			if err != nil {
				t.Fatal(err)
			}
			again, err := ArchiveDelivery(dir, id, files)
			if err != nil || !bytes.Equal(canon(t, first), canon(t, again)) {
				t.Fatal("archive replay changed", err)
			}
			if _, err = os.Lstat(filepath.Join(dir, id)); !os.IsNotExist(err) {
				t.Fatal("active job remains", err)
			}
			if err = CheckDelivery(filepath.Join(dir, "archives"), id, files); err != nil {
				t.Fatal(err)
			}
			if err = Deliver(dir, strings.Repeat("c", 64), files); err != nil {
				t.Fatal("new job blocked", err)
			}
		})
	}
}
func TestArchiveDeliveryPreservesDamagedEvidence(t *testing.T) {
	for _, mode := range []string{"missing-marker", "changed-marker", "missing-archive", "changed-file", "symlink-archive", "symlink-member", "both-trees"} {
		t.Run(mode, func(t *testing.T) {
			dir := temp(t)
			id, files := archiveFixture()
			if err := Deliver(dir, id, files); err != nil {
				t.Fatal(err)
			}
			if _, err := ArchiveDelivery(dir, id, files); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(dir, id+".archive.json")
			arch := filepath.Join(dir, "archives", id)
			switch mode {
			case "missing-marker":
				os.Remove(marker)
			case "changed-marker":
				write(t, marker, []byte("{}"))
			case "missing-archive":
				os.Rename(arch, arch+"-retained")
			case "changed-file":
				write(t, filepath.Join(arch, "request.json"), []byte("changed"))
			case "symlink-archive":
				os.Rename(arch, arch+"-retained")
				os.Symlink(arch+"-retained", arch)
			case "symlink-member":
				p := filepath.Join(arch, "request.json")
				os.Rename(p, p+"-retained")
				os.Symlink(p+"-retained", p)
			case "both-trees":
				os.Mkdir(filepath.Join(dir, id), 0700)
			}
			if _, err := ArchiveDelivery(dir, id, files); err == nil {
				t.Fatal("damaged state accepted")
			}
			if err := Deliver(dir, id, files); err == nil {
				t.Fatal("damaged retired state redelivered")
			}
		})
	}
}
func TestArchiveDeliveryRequiresCompleteExactSelection(t *testing.T) {
	dir := temp(t)
	id, files := archiveFixture()
	if err := Deliver(dir, id, files); err != nil {
		t.Fatal(err)
	}
	wrong := map[string][]byte{"request.json": []byte("changed"), "artifacts/binary": files["artifacts/binary"]}
	if _, err := ArchiveDelivery(dir, id, wrong); err == nil {
		t.Fatal("wrong selection archived")
	}
	if err := CheckDelivery(dir, id, files); err != nil {
		t.Fatal("original damaged", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, id+".archive.json")); !os.IsNotExist(err) {
		t.Fatal("wrong selection retired job")
	}
	os.Remove(filepath.Join(dir, id, "delivery.json"))
	if _, err := ArchiveDelivery(dir, id, files); err == nil {
		t.Fatal("partial delivery archived")
	}
}
func TestCourierStopsBeforeForwardingRetiredJobs(t *testing.T) {
	dir := temp(t)
	id, files := archiveFixture()
	c := CourierConfig{Schema: "upside-submission-courier/1", ProfileSHA256: strings.Repeat("a", 64), RequestSHA256: id, WorkerMailbox: directory(t, dir, "wm"), SignerMailbox: directory(t, dir, "sm"), SignerDevice: directory(t, dir, "sd"), ProviderDevice: directory(t, dir, "pd"), WorkerJobs: directory(t, dir, "wj"), SignerJobs: directory(t, dir, "sj"), StatusDirectory: directory(t, dir, "status")}
	if err := Deliver(c.WorkerJobs, id, files); err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveDelivery(c.WorkerJobs, id, files); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(c.ProviderDevice, id+".txraw"), []byte("must not forward"))
	if _, err := CourierStep(c, nil, nil, nil, time.Now()); !errors.Is(err, ErrArchived) {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(c.SignerJobs, id), filepath.Join(c.SignerDevice, id+".txraw")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("retired job forwarded", p)
		}
	}
}
