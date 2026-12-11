package operations

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/composerelease"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/jobsupervisor"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	"gorm.io/gorm"
)

var ErrReleaseApproval = errors.New("a current approval is required for this app and image")
var ErrReleaseHost = errors.New("the registered host needs root SSH with a saved host key")

func ReleaseRunID(proposal string) string {
	digest := sha256.Sum256([]byte("nexus:compose-release\x00" + proposal))
	return hex.EncodeToString(digest[:16])
}

type releaseApproval struct {
	AppID                 string
	ComposePath           string
	Service               string
	ComposeRevision       string
	Image                 string
	ApprovedAt            *time.Time
	ApprovedBy            string
	SubmittedBy           string
	ExpiresAt             time.Time
	RequireSecondReviewer bool
	GitHubRunID           string `gorm:"column:github_run_id"`
	Repository            string
}

func (s *Service) approvedRelease(tx *gorm.DB, server, app, proposal string, requireFresh bool) (releaseApproval, error) {
	var row releaseApproval
	query := tx.Table("deployment_proposals AS p").Select("p.app_id,p.compose_path,p.service,p.compose_revision,p.image,p.approved_at,p.approved_by,p.submitted_by,p.expires_at,p.require_second_reviewer,p.github_run_id,d.repository").
		Joins("JOIN deployment_policies d ON d.app_id=p.app_id AND d.revision=p.policy_revision AND d.compose_path=p.compose_path AND d.compose_revision=p.compose_revision AND d.service=p.service").
		Joins("JOIN deployed_apps a ON a.id=p.app_id AND a.server_id=p.server_id AND a.compose_path=p.compose_path").
		Where("p.id=? AND p.server_id=?", proposal, server)
	if app != "" {
		query = query.Where("p.app_id=?", app)
	}
	if err := query.Take(&row).Error; err != nil {
		return row, err
	}
	repository, _, _ := strings.Cut(row.Image, "@")
	if row.ApprovedAt == nil || row.ApprovedBy == "" || repository != row.Repository ||
		(requireFresh && !row.ExpiresAt.After(time.Now().UTC())) ||
		(row.RequireSecondReviewer && row.ApprovedBy == row.SubmittedBy) {
		return row, ErrReleaseApproval
	}
	grants := authorization.New(tx)
	if !grants.All(row.SubmittedBy, server, "servers.read", "deployments.read", "deployments.execute") ||
		!grants.All(row.ApprovedBy, server, "servers.read", "deployments.read", "deployments.approve") {
		return row, ErrReleaseApproval
	}
	if row.GitHubRunID != "" && (!grants.Check(row.SubmittedBy, "settings.manage", "") ||
		!features.Enabled(tx, features.GitHub, s.AutomationEnabled)) {
		return row, ErrReleaseApproval
	}
	return row, nil
}

func (s *Service) releaseHostPinned(server string) bool {
	var host models.Server
	return s.DB.Select("username", "private_key_enc", "known_host_key").First(&host, "id=?", server).Error == nil &&
		host.Username == "root" && host.PrivateKeyEnc != "" && len(host.KnownHostKey) == 50 && strings.HasPrefix(host.KnownHostKey, "SHA256:")
}

func (s *Service) StartApprovedRelease(ctx context.Context, actor, session, server, app, proposal string) (models.SupervisedRun, error) {
	if !s.enabledNow() {
		return models.SupervisedRun{}, ErrDisabled
	}
	approval, err := s.approvedRelease(s.DB.WithContext(ctx), server, app, proposal, true)
	if err != nil {
		return models.SupervisedRun{}, err
	}
	if !s.releaseHostPinned(server) {
		return models.SupervisedRun{}, ErrReleaseHost
	}
	release := composerelease.Release{Directory: approval.ComposePath, Service: approval.Service, Revision: approval.ComposeRevision, Image: approval.Image}
	if !release.Valid() {
		return models.SupervisedRun{}, remoteaction.ErrInput
	}
	input, err := json.Marshal(release)
	if err != nil {
		return models.SupervisedRun{}, err
	}
	defer clear(input)
	command := composerelease.Command(false)
	target := sha256.Sum256([]byte(approval.AppID + "\x00" + release.Service))
	run := models.SupervisedRun{
		ID: ReleaseRunID(proposal), Kind: "operation", Action: remoteaction.ApprovedRelease,
		SourceSessionID: session, ServerID: server, ActorID: actor, TargetHash: hex.EncodeToString(target[:]),
		CommandHash: jobsupervisor.DigestWithInput(command, input), OperationContext: proposal, State: "prepared", CreatedAt: time.Now().UTC(),
	}
	return s.reserveAndDispatch(ctx, run, command, input, 600, &release)
}
