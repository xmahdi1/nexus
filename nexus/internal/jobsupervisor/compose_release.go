package jobsupervisor

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/composerelease"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
)

func (s *Service) DispatchRelease(ctx context.Context, run models.SupervisedRun, release composerelease.Release, input []byte) (Snapshot, error) {
	noDispatch := func(detail string) (Snapshot, error) {
		result := Snapshot{State: "not_started", NoDispatch: true, Released: true, Detail: detail}
		return result, s.Save(run, result)
	}
	if run.Action != remoteaction.ApprovedRelease || !release.Valid() || s.Guard == nil || !s.Guard() {
		return noDispatch("release_authority_changed")
	}
	client, err := s.connect(ctx, run.ServerID)
	if err != nil {
		return noDispatch("release_connection_unavailable")
	}
	probe, _ := audit.WithResult(ctx)
	response, err := nexusssh.Run(probe, client, composerelease.Command(true), bytes.NewReader(input), 10*time.Second)
	if err != nil {
		return noDispatch("reviewed_compose_unavailable")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(response))
	defer clear(data)
	if err != nil || release.Validate(data) != nil {
		return noDispatch("reviewed_compose_invalid")
	}
	return s.DispatchWithInput(ctx, run, composerelease.Command(false), input)
}
