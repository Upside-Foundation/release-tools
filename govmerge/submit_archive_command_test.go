package main

import (
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	"io"
	"strings"
	"testing"
)

func TestArchiveCommandRequiresMatchingTerminalOutcomes(t *testing.T) {
	base := func() sub.Record {
		return sub.Record{RequestSHA256: strings.Repeat("a", 64), Request: []byte("selected request"), Phase: "confirmed", TxSHA256: strings.Repeat("b", 64), Receipt: &sub.Receipt{ProposalID: 7, Height: 20}}
	}
	if err := matchingTerminalJobs(base(), base()); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"request", "phase", "tx", "proposal", "height", "code", "no-receipt", "pending"} {
		t.Run(mode, func(t *testing.T) {
			w, s := base(), base()
			switch mode {
			case "request":
				s.Request = []byte("other")
			case "phase":
				s.Phase = "failed"
			case "tx":
				s.TxSHA256 = strings.Repeat("c", 64)
			case "proposal":
				s.Receipt.ProposalID++
			case "height":
				s.Receipt.Height++
			case "code":
				s.Receipt.Code++
			case "no-receipt":
				s.Receipt = nil
			case "pending":
				w.Phase = "handoff"
				s.Phase = "handoff"
			}
			if err := matchingTerminalJobs(w, s); err == nil {
				t.Fatal("mismatched outcome accepted")
			}
		})
	}
	w, s := base(), base()
	w.Phase = "expired"
	s.Phase = "expired"
	if err := matchingTerminalJobs(w, s); err == nil {
		t.Fatal("missing expiration accepted")
	}
	w.Expiration = &sub.ExpirationReceipt{}
	s.Expiration = &sub.ExpirationReceipt{}
	if err := matchingTerminalJobs(w, s); err != nil {
		t.Fatal(err)
	}
}
func TestArchiveCommandRefusesInvalidInvocation(t *testing.T) {
	for _, args := range [][]string{nil, {"--force"}, {"--request-sha256", strings.Repeat("a", 64), "extra"}, {"--session-file", "not-used"}} {
		if err := cmdSubmitArchive(args, io.Discard); err == nil {
			t.Fatal("invalid invocation accepted")
		}
	}
}
