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
	"github.com/xmahdi1/nexus/internal/githubactions"
	"github.com/xmahdi1/nexus/internal/jobsupervisor"
	"github.com/xmahdi1/nexus/internal/models"
	"github.com/xmahdi1/nexus/internal/remoteaction"
	"gorm.io/gorm"
)

var ErrReleaseApproval = errors.New("a current approval is required for this app and image")
var ErrReleaseHost = errors.New("the registered host needs root SSH with a saved host key")

func (s *Service) InspectRelease(ctx context.Context, server, directory string, allowed func() bool) (composerelease.RecipeSummary, error) {
	if !allowed() {
		return composerelease.RecipeSummary{}, authorization.ErrDenied
	}
	if !s.releaseHostPinned(server) {
		return composerelease.RecipeSummary{}, ErrReleaseHost
	}
	inspector, ok := s.newController(func() bool { return allowed() && s.releaseHostPinned(server) }).(interface {
		InspectRelease(context.Context, string, string) (composerelease.RecipeSummary, error)
	})
	if !ok {
		return composerelease.RecipeSummary{}, composerelease.ErrRecipe
	}
	return inspector.InspectRelease(ctx, server, directory)
}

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
	SourceKind            string
	SourceProposalID      string
	RequireHealth         bool
	RequireAttestation    bool
	GitHubCommit          string                      `gorm:"column:github_commit"`
	Workflow              githubactions.WorkflowScope `gorm:"embedded;embeddedPrefix:github_"`
}

func (s *Service) approvedRelease(tx *gorm.DB, server, app, proposal string, requireFresh bool) (releaseApproval, error) {
	var row releaseApproval
	query := tx.Table("deployment_proposals AS p").Select("p.app_id,p.compose_path,p.service,p.compose_revision,p.image,p.approved_at,p.approved_by,p.submitted_by,p.expires_at,p.require_second_reviewer,p.github_run_id,p.github_commit,p.source_kind,p.source_proposal_id,d.repository,p.require_health,p.require_attestation,d.github_repository,d.github_repository_id,d.github_workflow,d.github_branch").
		Joins("JOIN deployment_policies d ON d.app_id=p.app_id AND d.revision=p.policy_revision AND d.compose_path=p.compose_path AND d.compose_revision=p.compose_revision AND d.service=p.service").
		Joins("JOIN deployed_apps a ON a.id=p.app_id AND a.server_id=p.server_id AND a.compose_path=p.compose_path").
		Where("d.needs_config_review=0 AND NOT EXISTS (SELECT 1 FROM app_config_revisions ar WHERE ar.app_id=p.app_id AND ar.state='pending')").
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
	if row.SourceKind == "rollback" {
		latest, err := LatestAppRollout(tx, server, row.AppID, row.Service, proposal)
		if err != nil || latest.OperationContext != row.SourceProposalID {
			return row, ErrReleaseApproval
		}
	}
	return row, nil
}

func LatestAppRollout(tx *gorm.DB, server, app, service, exceptProposal string) (models.SupervisedRun, error) {
	var run models.SupervisedRun
	err := tx.Table("supervised_runs AS r").Select("r.*").
		Joins("JOIN deployment_proposals p ON p.id=r.operation_context AND p.server_id=r.server_id").
		Where("r.server_id=? AND r.kind='operation' AND r.action=? AND p.app_id=? AND p.service=? AND p.id<>?", server, remoteaction.ApprovedRelease, app, service, exceptProposal).
		Order("r.created_at DESC, r.id DESC").Take(&run).Error
	return run, err
}

// PreviousImage returns only the digest emitted by the verified release worker.
// The worker omits it when the previous image or running state was ambiguous.
func (s *Service) PreviousImage(run models.SupervisedRun) (string, error) {
	if run.Action != remoteaction.ApprovedRelease || run.FinishedAt == nil || run.VerifiedAt == nil {
		return "", ErrReleaseApproval
	}
	receipt, err := s.newController(nil).Cached(run)
	if err != nil || !receipt.Verified || receipt.Truncated {
		return "", ErrReleaseApproval
	}
	var candidate string
	for _, line := range strings.Split(receipt.Output, "\n") {
		if image, found := strings.CutPrefix(line, "Rollback candidate "); found {
			if candidate != "" {
				return "", ErrReleaseApproval
			}
			candidate = image
		}
	}
	if candidate == "" {
		return "", ErrReleaseApproval
	}
	return candidate, nil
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
	release.RequireHealth = approval.RequireHealth
	if approval.RequireAttestation {
		release.Attestation = &composerelease.Attestation{Scope: approval.Workflow, Commit: approval.GitHubCommit}
	}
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
