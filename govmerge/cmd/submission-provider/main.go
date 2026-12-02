// submission-provider runs separately from the worker and protected gate.
// Only this process receives a narrowly scoped temporary KMS session.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	provider "github.com/Upside-Foundation/release-tools/govmerge/kmsprovider"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
)

func read(path string, max int) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > int64(max) {
		return nil, fmt.Errorf("bounded regular input required")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if len(b) > max {
		return nil, fmt.Errorf("input too large")
	}
	return b, e
}
func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("operation required: init, sign, recover-response, archive")
	}
	op := args[0]
	if op != "init" && op != "sign" && op != "recover-response" && op != "archive" {
		return fmt.Errorf("unknown provider operation")
	}
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	state := f.String("state", "", "previously initialized private device state")
	profile := f.String("profile", "", "independently provisioned public profile")
	profilePin := f.String("profile-sha256", "", "independent profile fingerprint")
	packet := f.String("packet", "", "protected gate device request")
	packetPin := f.String("packet-sha256", "", "independently selected device request fingerprint")
	key := f.String("key-arn", "", "immutable KMS key ARN")
	region := f.String("region", "", "selected region; must match key ARN")
	session := f.String("session-file", "", "private temporary session file; device process only")
	response := f.String("response", "", "exact retained public provider response; recovery only")
	device := f.String("device", "", "protected gate device mailbox receiving exact TxRaw")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	if e := provider.ValidateKey(*region, *key); e != nil {
		return e
	}
	p, e := read(*profile, sub.MaxDocument)
	if e != nil {
		return e
	}
	if op == "init" {
		if *packet != "" || *packetPin != "" || *session != "" || *response != "" || *device != "" {
			return fmt.Errorf("initialization accepts enrollment only")
		}
		if e = sub.InitializeProvider(*state, p, *profilePin, *key); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"phase": "initialized"})
	}
	if op == "archive" {
		if *session != "" || *response != "" || *device != "" {
			return fmt.Errorf("archival accepts a retained packet, not credentials or a delivery destination")
		}
		b, e := read(*packet, 1<<20)
		if e != nil {
			return e
		}
		d, e := sub.OpenProvider(*state, p, *profilePin, *key)
		if e != nil {
			return e
		}
		defer d.Close()
		result, e := d.ArchivePacket(b, *packetPin)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if op == "sign" && (*session == "" || *response != "") || op == "recover-response" && (*session != "" || *response == "") {
		return fmt.Errorf("signing and offline recovery flags cannot be combined")
	}
	if !filepath.IsAbs(*device) || filepath.Clean(*device) != *device {
		return fmt.Errorf("absolute protected device mailbox required")
	}
	statePath, e := filepath.EvalSymlinks(*state)
	if e != nil {
		return e
	}
	devicePath, e := filepath.EvalSymlinks(*device)
	if e != nil {
		return e
	}
	if statePath == devicePath || strings.HasPrefix(statePath, devicePath+string(filepath.Separator)) || strings.HasPrefix(devicePath, statePath+string(filepath.Separator)) {
		return fmt.Errorf("provider state and device mailbox must be separate")
	}
	// Validate the receiving mailbox before any signing effect. A later failed
	// delivery can retry the retained response without calling KMS again.
	box, e := sub.OpenMailbox(*device)
	if e != nil {
		return e
	}
	defer box.Close()
	b, e := read(*packet, 1<<20)
	if e != nil {
		return e
	}
	d, e := sub.OpenProvider(*state, p, *profilePin, *key)
	if e != nil {
		return e
	}
	defer d.Close()
	var raw []byte
	if op == "sign" {
		client, e := provider.New(*region, *key, provider.SessionFile{Path: *session})
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		raw, e = d.SignPacket(ctx, b, *packetPin, client)
		if e != nil {
			return e
		}
	} else {
		r, e := read(*response, 8192)
		if e != nil {
			return e
		}
		raw, e = d.ImportResponse(b, *packetPin, r)
		if e != nil {
			return e
		}
	}
	var req sub.DeviceRequest
	if e = json.Unmarshal(b, &req); e != nil {
		return e
	}
	if e = box.PublishSigned(req.Signing.RequestSHA256, raw); e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"phase": "response-published", "request_sha256": req.Signing.RequestSHA256, "scope": "device-response-only"})
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
