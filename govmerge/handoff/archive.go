package handoff

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

var ErrArchived = errors.New("selected transport job is retired; do not recreate or forward it")

// CheckRetainedDelivery validates an exact active or archived delivery without
// moving or recreating anything. A tombstone with an active tree is a supported
// interrupted archive; an archived tree without its tombstone is state loss.
func CheckRetainedDelivery(dir, id string, files map[string][]byte) error {
	spec, err := receipt(id, files)
	if err != nil {
		return err
	}
	if err = SafeDirectory(dir); err != nil {
		return err
	}
	marker, markerErr := cf.Read(filepath.Join(dir, id+".archive.json"), 1<<20)
	if markerErr != nil && !os.IsNotExist(markerErr) {
		return markerErr
	}
	if markerErr == nil {
		want, _ := rv.Canonical(ArchiveReceipt{Schema: "upside-delivery-archive/1", Delivery: spec})
		if !bytes.Equal(marker, want) {
			return fmt.Errorf("retained delivery tombstone changed")
		}
	}
	_, activeErr := os.Lstat(filepath.Join(dir, id))
	archiveDir := filepath.Join(dir, "archives")
	if _, err = os.Lstat(archiveDir); err == nil {
		if err = SafeDirectory(archiveDir); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	_, archivedErr := os.Lstat(filepath.Join(archiveDir, id))
	if activeErr != nil && !os.IsNotExist(activeErr) {
		return activeErr
	}
	if archivedErr != nil && !os.IsNotExist(archivedErr) {
		return archivedErr
	}
	active, archived := activeErr == nil, archivedErr == nil
	if active == archived {
		return fmt.Errorf("exactly one retained delivery required")
	}
	if archived {
		if markerErr != nil {
			return fmt.Errorf("retained archive tombstone missing")
		}
		return CheckDelivery(archiveDir, id, files)
	}
	return CheckDelivery(dir, id, files)
}

type ArchiveReceipt struct {
	Schema   string  `json:"schema"`
	Delivery Receipt `json:"delivery"`
}

// Retired checks both the durable tombstone and the archive directory. Either
// blocks new delivery, including when one of those retained records is lost.
func Retired(dir, id string) error {
	if !Digest(id) {
		return fmt.Errorf("invalid transport identity")
	}
	if err := SafeDirectory(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, "archives")); err == nil {
		if err = SafeDirectory(filepath.Join(dir, "archives")); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, path := range []string{filepath.Join(dir, id+".archive.json"), filepath.Join(dir, "archives", id)} {
		if _, err := os.Lstat(path); err == nil {
			return ErrArchived
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// ArchiveDelivery atomically moves a complete exact delivery on the same
// filesystem. Callers must first hold the relevant service locks and establish
// terminal outcomes. It grants no release or transaction authority.
func ArchiveDelivery(dir, id string, files map[string][]byte) (ArchiveReceipt, error) {
	return archiveDelivery(dir, id, files, nil)
}
func archiveDelivery(dir, id string, files map[string][]byte, step func(string) error) (ArchiveReceipt, error) {
	spec, err := receipt(id, files)
	out := ArchiveReceipt{Schema: "upside-delivery-archive/1", Delivery: spec}
	if err != nil {
		return out, err
	}
	if err = SafeDirectory(dir); err != nil {
		return out, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return out, err
	}
	defer r.Close()
	lock, err := r.OpenFile(".delivery-lock", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return out, fmt.Errorf("invalid delivery lock")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return out, fmt.Errorf("delivery is active: %w", err)
	}
	if err = r.Mkdir("archives", 0700); err != nil && !os.IsExist(err) {
		return out, err
	}
	archiveDir := filepath.Join(dir, "archives")
	if err = SafeDirectory(archiveDir); err != nil {
		return out, err
	}
	archives, err := r.OpenRoot("archives")
	if err != nil {
		return out, err
	}
	defer archives.Close()
	if err = cf.Sync(r); err != nil {
		return out, err
	}
	encoded, _ := rv.Canonical(out)
	marker, err := cf.ReadAt(r, id+".archive.json", 1<<20)
	marked := err == nil
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	if marked && !bytes.Equal(marker, encoded) {
		return out, fmt.Errorf("archive tombstone differs from selected delivery")
	}
	_, activeErr := r.Lstat(id)
	_, archivedErr := archives.Lstat(id)
	active, archived := activeErr == nil, archivedErr == nil
	if activeErr != nil && !os.IsNotExist(activeErr) {
		return out, activeErr
	}
	if archivedErr != nil && !os.IsNotExist(archivedErr) {
		return out, archivedErr
	}
	if active == archived {
		return out, fmt.Errorf("archive requires exactly one retained delivery tree")
	}
	if archived && !marked {
		return out, fmt.Errorf("archive tombstone lost; preserve evidence for recovery")
	}
	checkDir := dir
	if archived {
		checkDir = archiveDir
	}
	if err = CheckDelivery(checkDir, id, files); err != nil {
		return out, err
	}
	// A durable marker precedes the rename, so an interrupted job cannot be
	// redelivered. An exact retry finishes the same move, never deletes a tree.
	if err = Put(r, id+".archive.json", encoded, 1<<20, nil); err != nil {
		return out, err
	}
	if step != nil {
		if err = step("archive-marker-durable"); err != nil {
			return out, err
		}
	}
	if active {
		if err = r.Rename(id, filepath.Join("archives", id)); err != nil {
			return out, err
		}
	}
	if step != nil {
		if err = step("archive-renamed"); err != nil {
			return out, err
		}
	}
	if err = cf.Sync(archives); err != nil {
		return out, err
	}
	if err = cf.Sync(r); err != nil {
		return out, err
	}
	if err = CheckDelivery(archiveDir, id, files); err != nil {
		return out, err
	}
	if step != nil {
		if err = step("archive-complete"); err != nil {
			return out, err
		}
	}
	return out, nil
}

// ReadDeliveryMember supports an exact administrative restart after archival.
// ArchiveDelivery will separately verify the complete set and tombstone.
func ReadDeliveryMember(dir, id, name string, limit int) ([]byte, error) {
	if _, err := receipt(id, map[string][]byte{name: {1}}); err != nil {
		return nil, err
	}
	base := filepath.Join(dir, id)
	if _, err := os.Lstat(base); os.IsNotExist(err) {
		base = filepath.Join(dir, "archives", id)
	} else if err != nil {
		return nil, err
	}
	if err := SafeDirectory(base); err != nil {
		return nil, err
	}
	return cf.Read(filepath.Join(base, name), limit)
}
