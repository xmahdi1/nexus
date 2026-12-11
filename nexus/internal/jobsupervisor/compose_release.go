package jobsupervisor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/composerelease"
	nexuscrypto "github.com/xmahdi1/nexus/internal/crypto"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
)

func (s *Service) InspectRelease(ctx context.Context, server, directory string) (composerelease.RecipeSummary, error) {
	if !composerelease.ValidDirectory(directory) || s.Guard == nil || !s.Guard() {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var host models.Server
	if s.DB.WithContext(ctx).First(&host, "id=?", server).Error != nil || host.Username != "root" || host.KnownHostKey == "" {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	key, err := nexuscrypto.Decrypt(s.Key, host.PrivateKeyEnc)
	if err != nil {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	defer clear(key)
	client, err := nexusssh.DialPinned(ctx, nexusssh.ServerConfig{ID: host.ID, Host: host.Host, Port: host.Port, User: host.Username, PrivKey: key}, host.KnownHostKey)
	if err != nil {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	defer client.Close()
	if !s.Guard() {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	input, err := json.Marshal(map[string]string{"directory": directory})
	if err != nil {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	probe, _ := audit.WithResult(ctx)
	response, err := nexusssh.Run(probe, client, composerelease.InspectCommand(), bytes.NewReader(input), 10*time.Second)
	if err != nil || !s.Guard() {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	data, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(response))
	defer clear(data)
	if err != nil {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	return composerelease.Summarize(data)
}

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
