package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
)

// Offline checker: no wallet credentials, network, state changes or TxRaw export.
func cmdSubmissionProvider(args []string) error {
	fs := flag.NewFlagSet("submit-check-provider", flag.ContinueOnError)
	profile := fs.String("profile", "", "independently enrolled public profile")
	profilePin := fs.String("profile-sha256", "", "independent profile fingerprint")
	packet := fs.String("packet", "", "public device request")
	packetPin := fs.String("packet-sha256", "", "independent device request fingerprint")
	keyID := fs.String("key-id", "", "independently configured immutable provider key identity")
	response := fs.String("response", "", "canonical public DER signature response")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("no positional arguments")
	}
	p, err := readPublicationDocument(*profile, sub.MaxDocument)
	if err != nil {
		return err
	}
	d, err := readPublicationDocument(*packet, 1<<20)
	if err != nil {
		return err
	}
	r, err := readPublicationDocument(*response, 8<<10)
	if err != nil {
		return err
	}
	result, err := sub.CheckProviderSignature(p, *profilePin, d, *packetPin, *keyID, r)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
