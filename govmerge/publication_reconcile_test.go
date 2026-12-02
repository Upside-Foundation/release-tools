package main

import (
	"context"
	"fmt"
	"testing"
)

// Publication can succeed remotely while a response is stale, lost or followed
// by an owner mutation. A successful response must not act as a completion
// certificate for the next candidate.
type publicationRaceRepo struct {
	*fakeRepo
	afterPublish    func(*fakeRepo)
	afterDownload   func(*fakeRepo)
	getError        bool
	lostResponse    bool
	wrongResponseID bool
	publishCalls    int
	readbacks       int
}

func (f *publicationRaceRepo) PublishRelease(ctx context.Context, id int64) (Release, error) {
	f.publishCalls++
	response, err := f.fakeRepo.PublishRelease(ctx, id)
	if err != nil {
		return response, err
	}
	if f.afterPublish != nil {
		f.afterPublish(f.fakeRepo)
	}
	if f.lostResponse {
		return Release{}, fmt.Errorf("publication response lost")
	}
	if f.wrongResponseID {
		response.ID++
	}
	return response, nil
}

func (f *publicationRaceRepo) GetRelease(ctx context.Context, id int64) (Release, error) {
	if f.publishCalls > 0 {
		f.readbacks++
		if f.getError {
			return Release{}, fmt.Errorf("read-back unavailable")
		}
	}
	return f.fakeRepo.GetRelease(ctx, id)
}

func (f *publicationRaceRepo) DownloadAsset(ctx context.Context, id int64) ([]byte, error) {
	b, err := f.fakeRepo.DownloadAsset(ctx, id)
	if f.afterDownload != nil {
		f.afterDownload(f.fakeRepo)
	}
	return b, err
}

func TestPublicationCompletionRejectsPostPublishChanges(t *testing.T) {
	for _, mode := range []string{"branch", "tag", "missing", "duplicate", "draft", "mutable", "classification", "assets", "read-back-unavailable", "response-id"} {
		t.Run(mode, func(t *testing.T) {
			r, base, _, _ := publicationFixture(t)
			f := &publicationRaceRepo{fakeRepo: base}
			f.afterPublish = func(repo *fakeRepo) {
				switch mode {
				case "branch":
					repo.branches["main"] = sha(1)
				case "tag":
					repo.tags["release-main-1"] = sha(1)
				case "missing":
					repo.releases = nil
				case "duplicate":
					other := repo.releases[0]
					other.ID++
					repo.releases = append(repo.releases, other)
				case "draft":
					repo.releases[0].Draft = true
				case "mutable":
					repo.releases[0].Immutable = false
				case "classification":
					repo.releases[0].Prerelease = true
				case "assets":
					repo.releases[0].Assets = nil
				case "read-back-unavailable":
					f.getError = true
				case "response-id":
					f.wrongResponseID = true
				}
			}
			r.repo = f
			if _, err := r.apply(context.Background()); err == nil {
				t.Fatal("reported completion from a stale write response", mode)
			}
			if f.publishCalls != 1 {
				t.Fatal("unexpected publication retry", f.publishCalls)
			}
		})
	}
}

func TestPublicationLostResponseReconcilesOnRetry(t *testing.T) {
	r, base, _, _ := publicationFixture(t)
	f := &publicationRaceRepo{fakeRepo: base, lostResponse: true}
	r.repo = f
	if _, err := r.apply(context.Background()); err == nil {
		t.Fatal("lost write response reported success")
	}
	if len(f.releases) != 1 || f.releases[0].Draft {
		t.Fatal("fixture did not publish remotely")
	}
	f.lostResponse = false
	plan, err := r.apply(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if plan.NeedMerge || plan.NeedRelease || f.publishCalls != 1 || f.ffCalls != 1 || f.readbacks != 1 {
		t.Fatalf("retry did not reconcile without writes: %+v, publications=%d, readbacks=%d", plan, f.publishCalls, f.readbacks)
	}
}

func TestPublicationRetryRechecksRefsAfterDownloads(t *testing.T) {
	r, base, _, _ := publicationFixture(t)
	if _, err := r.apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := &publicationRaceRepo{fakeRepo: base}
	f.afterDownload = func(repo *fakeRepo) { repo.branches["main"] = sha(1) }
	r.repo = f
	if _, err := r.apply(context.Background()); err == nil {
		t.Fatal("retry reported completion despite a branch change during verification")
	}
	if f.publishCalls != 0 || f.ffCalls != 1 {
		t.Fatal("reconciliation attempted to repair remote state")
	}
}

func TestPublicationReadBackFailureCanRetryWithoutRepublishing(t *testing.T) {
	r, base, _, _ := publicationFixture(t)
	f := &publicationRaceRepo{fakeRepo: base, getError: true}
	r.repo = f
	if _, err := r.apply(context.Background()); err == nil {
		t.Fatal("read-back error was ignored")
	}
	f.getError = false
	if _, err := r.apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.publishCalls != 1 || f.ffCalls != 1 {
		t.Fatal("retry repeated privileged writes")
	}
}
