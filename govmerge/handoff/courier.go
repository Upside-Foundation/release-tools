package handoff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	cf "github.com/Upside-Foundation/release-tools/govmerge/candidatefiles"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
	rv "github.com/Upside-Foundation/release-tools/releaseverify"
)

type CourierConfig struct {
	Schema          string `json:"schema"`
	ProfileSHA256   string `json:"profile_sha256"`
	RequestSHA256   string `json:"request_sha256"`
	WorkerMailbox   string `json:"worker_mailbox"`
	SignerMailbox   string `json:"signer_mailbox"`
	SignerDevice    string `json:"signer_device"`
	ProviderDevice  string `json:"provider_device"`
	WorkerJobs      string `json:"worker_jobs"`
	SignerJobs      string `json:"signer_jobs"`
	StatusDirectory string `json:"status_directory"`
}
type DeliveryProgress struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}
type CourierReport struct {
	Schema         string             `json:"schema"`
	Scope          string             `json:"scope"`
	ProfileSHA256  string             `json:"profile_sha256"`
	RequestSHA256  string             `json:"request_sha256"`
	ManifestSHA256 string             `json:"manifest_sha256"`
	At             string             `json:"at"`
	Deliveries     []DeliveryProgress `json:"deliveries"`
}

func ParseCourier(raw []byte, pin string) (CourierConfig, error) {
	var c CourierConfig
	if !Digest(pin) || rv.Digest(raw) != pin {
		return c, fmt.Errorf("courier configuration pin differs")
	}
	if e := Exact(raw, 65536, &c); e != nil {
		return c, e
	}
	if c.Schema != "upside-submission-courier/1" || !Digest(c.ProfileSHA256) || !Digest(c.RequestSHA256) {
		return c, fmt.Errorf("invalid courier scope")
	}
	if e := Separate(c.WorkerMailbox, c.SignerMailbox, c.SignerDevice, c.ProviderDevice, c.WorkerJobs, c.SignerJobs, c.StatusDirectory); e != nil {
		return c, e
	}
	return c, nil
}
func CourierStep(c CourierConfig, profile, request []byte, files map[string][]byte, now time.Time) (CourierReport, error) {
	out := CourierReport{Schema: "upside-courier-progress/1", Scope: "delivery-observation-only", ProfileSHA256: c.ProfileSHA256, RequestSHA256: c.RequestSHA256, At: now.UTC().Format(time.RFC3339Nano), Deliveries: []DeliveryProgress{}}
	cfg, _ := rv.Canonical(c)
	if _, e := ParseCourier(cfg, rv.Digest(cfg)); e != nil {
		return out, e
	}
	// A stale courier must stop before forwarding any mailbox data, even if only
	// one of the two job directories has completed its retirement.
	for _, dir := range []string{c.WorkerJobs, c.SignerJobs} {
		if e := Retired(dir, c.RequestSHA256); e != nil {
			return out, e
		}
	}
	report := sub.Preflight(profile, c.ProfileSHA256, request, c.RequestSHA256, files, now)
	out.ManifestSHA256 = report.ManifestSHA256
	if !report.LocalChecksPassed {
		return out, fmt.Errorf("courier job rejected: %v", report.Blockers)
	}
	packageFiles := map[string][]byte{"request.json": request}
	for n, b := range files {
		packageFiles["artifacts/"+n] = b
	}
	var failures []error
	for _, d := range []struct{ name, path string }{{"worker-inputs", c.WorkerJobs}, {"signer-inputs", c.SignerJobs}} {
		e := Deliver(d.path, c.RequestSHA256, packageFiles)
		if e != nil {
			out.Deliveries = append(out.Deliveries, DeliveryProgress{d.name, "blocked", e.Error()})
			failures = append(failures, e)
		} else {
			out.Deliveries = append(out.Deliveries, DeliveryProgress{d.name, "delivered", "Exact request and artifact bytes retained."})
		}
	}
	if len(failures) > 0 {
		return out, errors.Join(failures...)
	}
	for _, route := range []struct {
		name, kind, src, dst, suffix string
		limit                        int
	}{
		{"request-to-signer", "request", c.WorkerMailbox, c.SignerMailbox, ".request.json", sub.MaxPacket},
		{"request-to-provider", "device", c.SignerDevice, c.ProviderDevice, ".signing.json", 1 << 20},
		{"response-to-signer", "signed", c.ProviderDevice, c.SignerDevice, ".txraw", sub.MaxTransaction},
		{"response-to-worker", "signed", c.SignerMailbox, c.WorkerMailbox, ".txraw", sub.MaxTransaction},
	} {
		progress := DeliveryProgress{route.name, "waiting", "Source service has not produced this selected file."}
		raw, e := cf.Read(filepath.Join(route.src, c.RequestSHA256+route.suffix), route.limit)
		if e == nil {
			e = sub.ValidateTransport(profile, c.ProfileSHA256, request, c.RequestSHA256, route.kind, raw, now)
		}
		if e == nil {
			dst, err := os.OpenRoot(route.dst)
			e = err
			if e == nil {
				e = Put(dst, c.RequestSHA256+route.suffix, raw, route.limit, nil)
				dst.Close()
			}
			if e == nil {
				progress.State = "delivered"
				progress.Detail = "Exact selected file retained; the receiving service verifies authority."
			}
		}
		if e != nil && !os.IsNotExist(e) {
			progress.State = "blocked"
			progress.Detail = e.Error()
			failures = append(failures, e)
		}
		out.Deliveries = append(out.Deliveries, progress)
	}
	return out, errors.Join(failures...)
}
