package submission

import (
	"bytes"
	"fmt"
	"os"

	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

const maxProviderArchives = 65536

type ProviderArchive struct {
	Schema         string `json:"schema"`
	ProfileSHA256  string `json:"profile_sha256"`
	KeyID          string `json:"key_id"`
	RequestSHA256  string `json:"request_sha256"`
	PacketSHA256   string `json:"packet_sha256"`
	ResponseSHA256 string `json:"response_sha256"`
}

func (d *ProviderDevice) archiveIndex(id string) (ProviderArchive, error) {
	var index ProviderArchive
	raw, err := readFile(d.box.root, id+".archive.json", 8192)
	if err != nil {
		return index, err
	}
	if err = exact(raw, 8192, &index); err != nil {
		return index, err
	}
	if index.Schema != "upside-provider-archive/1" || index.ProfileSHA256 != d.pin || index.KeyID != d.keyID || index.RequestSHA256 != id || !digest(index.PacketSHA256) || !digest(index.ResponseSHA256) {
		return index, fmt.Errorf("provider archive index mismatch")
	}
	return index, nil
}
func privateProviderChild(root *os.Root, name string, create bool) (*os.Root, error) {
	if create {
		if err := root.Mkdir(name, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
		if err := syncRoot(root); err != nil {
			return nil, err
		}
	}
	before, err := root.Lstat(name)
	if err != nil || !before.IsDir() || before.Mode().Perm()&0077 != 0 || before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("provider archive directory missing or redirected")
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := child.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		child.Close()
		return nil, fmt.Errorf("provider archive changed while opening")
	}
	return child, nil
}
func (d *ProviderDevice) archivedResponse(packet []byte, pin, id string) ([]byte, bool, error) {
	index, err := d.archiveIndex(id)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if index.PacketSHA256 != pin || rv.Digest(packet) != pin {
		return nil, true, fmt.Errorf("archived provider request differs")
	}
	archives, err := privateProviderChild(d.box.root, "archives", false)
	if err != nil {
		return nil, true, err
	}
	defer archives.Close()
	root, err := privateProviderChild(archives, id, false)
	if err != nil {
		return nil, true, err
	}
	defer root.Close()
	intent, err := readFile(root, "intent.json", maxSigningPacket)
	if err != nil || !bytes.Equal(intent, packet) {
		return nil, true, fmt.Errorf("archived provider intent missing or changed")
	}
	response, err := readFile(root, "response.json", 8192)
	if err != nil || rv.Digest(response) != index.ResponseSHA256 {
		return nil, true, fmt.Errorf("archived provider response missing or changed")
	}
	_, raw, err := providerTransaction(d.profile, d.pin, packet, pin, d.keyID, response)
	if err != nil {
		return nil, true, err
	}
	// Re-sync surviving exact files before reporting a replayable outcome.
	box := Mailbox{root: root}
	if err = box.write("intent.json", intent, maxSigningPacket); err != nil {
		return nil, true, err
	}
	if err = box.write("response.json", response, 8192); err != nil {
		return nil, true, err
	}
	return raw, true, nil
}

// ArchivePacket retains a complete immutable response outside the bounded
// active-intent set. Its small replay barrier stays in the active directory.
// Unknown outcomes remain active and cannot be archived, erased or re-signed.
func (d *ProviderDevice) ArchivePacket(packet []byte, pin string) (ProviderArchive, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var result ProviderArchive
	if err := d.usable(); err != nil {
		return result, err
	}
	_, req, err := providerPacket(d.profile, d.pin, packet, pin, d.keyID)
	if err != nil {
		return result, err
	}
	id := req.Signing.RequestSHA256
	_, found, err := d.archivedResponse(packet, pin, id)
	if err != nil {
		return result, err
	}
	if !found {
		intent, err := readFile(d.box.root, id+".intent.json", maxSigningPacket)
		if err != nil || !bytes.Equal(intent, packet) {
			return result, fmt.Errorf("provider archival requires the exact retained intent")
		}
		response, err := readFile(d.box.root, id+".response.json", 8192)
		if os.IsNotExist(err) {
			return result, ErrProviderOutcomeUnknown
		}
		if err != nil {
			return result, err
		}
		if _, _, err = providerTransaction(d.profile, d.pin, packet, pin, d.keyID, response); err != nil {
			return result, err
		}
		dir, err := d.box.root.Open(".")
		if err != nil {
			return result, err
		}
		names, err := dir.Readdirnames(maxProviderArchives + 3*MaxHistory + 32)
		dir.Close()
		if err != nil {
			return result, err
		}
		count := 0
		for _, name := range names {
			if len(name) == len(id+".archive.json") && name[len(id):] == ".archive.json" {
				count++
			}
		}
		if count >= maxProviderArchives || len(names) >= maxProviderArchives+3*MaxHistory+32 {
			return result, fmt.Errorf("provider archive index capacity reached; preserve state")
		}
		archives, err := privateProviderChild(d.box.root, "archives", true)
		if err != nil {
			return result, err
		}
		defer archives.Close()
		root, err := privateProviderChild(archives, id, true)
		if err != nil {
			return result, err
		}
		defer root.Close()
		box := Mailbox{root: root}
		if err = box.write("intent.json", intent, maxSigningPacket); err != nil {
			return result, err
		}
		if err = box.write("response.json", response, 8192); err != nil {
			return result, err
		}
		d.at("provider-archive-files-durable")
		result = ProviderArchive{Schema: "upside-provider-archive/1", ProfileSHA256: d.pin, KeyID: d.keyID, RequestSHA256: id, PacketSHA256: pin, ResponseSHA256: rv.Digest(response)}
		encoded, err := rv.Canonical(result)
		if err != nil {
			return result, err
		}
		if err = d.persist(id+".archive.json", encoded, 8192); err != nil {
			return result, err
		}
		d.at("provider-archive-index-durable")
	} else {
		result, err = d.archiveIndex(id)
		if err != nil {
			return result, err
		}
	}
	// An index is durable before active copies are removed. Verify once more so a
	// damaged copy is retained for investigation rather than silently discarded.
	if _, _, err = d.archivedResponse(packet, pin, id); err != nil {
		return result, err
	}
	for _, entry := range []struct {
		name, pin string
		limit     int
	}{{id + ".intent.json", result.PacketSHA256, maxSigningPacket}, {id + ".response.json", result.ResponseSHA256, 8192}} {
		data, err := readFile(d.box.root, entry.name, entry.limit)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || rv.Digest(data) != entry.pin {
			return result, fmt.Errorf("active provider record changed during archival")
		}
		if err = d.box.root.Remove(entry.name); err != nil {
			d.poisoned = true
			return result, err
		}
		d.at("provider-archive-active-removed")
	}
	if err = syncRoot(d.box.root); err != nil {
		d.poisoned = true
		return result, err
	}
	d.at("provider-archive-complete")
	return result, nil
}
