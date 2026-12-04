package inventory

import (
	"context"
	"strconv"
	"time"

	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/features"
	"github.com/xmahdi1/nexus/internal/githubactions"
	"gorm.io/gorm"
)

const searchRepositoryWindow = 100
const repositoryImportLimit = 10

type SearchRepositoryImport struct {
	ProjectID   string    `json:"projectId"`
	ProjectName string    `json:"projectName"`
	RevisionID  string    `json:"revisionId"`
	CommitSHA   string    `json:"commitSha"`
	CreatedAt   time.Time `json:"createdAt"`
}

type SearchRepository struct {
	ID             string                   `json:"id"`
	ServerID       string                   `json:"serverId"`
	Owner          string                   `json:"owner"`
	Name           string                   `json:"name"`
	RepositoryID   int64                    `json:"repositoryId"`
	CreatedAt      time.Time                `json:"createdAt"`
	URL            string                   `json:"url" gorm:"-"`
	MatchedFields  []string                 `json:"matchedFields" gorm:"-"`
	Imports        []SearchRepositoryImport `json:"imports" gorm:"-"`
	ImportsLimited bool                     `json:"importsLimited" gorm:"-"`
}

type repositorySearchScope struct {
	connections []string
	importHosts []string
	scanned     int
	shared      bool
}

func validRepositorySearchID(id string) bool { return githubactions.ValidRequestID(id) }

func repositorySearchRows(tx *gorm.DB, actor string, allowed *gorm.DB, shared bool) *gorm.DB {
	policy := authorization.New(tx)
	hosts := allowed.Where("servers.id IN (?)", policy.ServerQuery(actor, "github.actions.read").Select("servers.id"))
	rows := tx.Table("github_connections").Where("disabled=0")
	if shared && policy.All(actor, "", "servers.read", "inventory.read", "github.actions.read") {
		return rows.Where("(server_id='' OR server_id IN (?))", hosts.Select("servers.id"))
	}
	return rows.Where("server_id IN (?)", hosts.Select("servers.id"))
}

// Search local, explicitly selected metadata. Connection credentials and project
// bundles are never read or decrypted; no provider client is constructed.
func (s *Service) searchRepositories(tx *gorm.DB, actor string, allowed *gorm.DB, query searchQuery, cursor *searchCursor, limit int, shared bool) ([]SearchRepository, repositorySearchScope, error) {
	result := []SearchRepository{}
	scope := repositorySearchScope{shared: shared}
	if cursor.RepositoriesDone {
		return result, scope, nil
	}
	if !features.Enabled(tx, features.GitHub, s.AutomationEnabledDefault) {
		cursor.RepositoriesDone = true
		return result, scope, nil
	}
	var rows []SearchRepository
	// The connection service creates lowercase 32-hex identities. Reject corrupt
	// identities before the window so they cannot poison the continuation cursor.
	if err := repositorySearchRows(tx, actor, allowed, shared).
		Select("id", "server_id", "owner", "name", "repository_id", "created_at").
		Where("id>? AND length(id)=32 AND id NOT GLOB ?", cursor.Repository, "*[^0-9a-f]*").
		Order("id").Limit(searchRepositoryWindow + 1).Scan(&rows).Error; err != nil {
		return nil, scope, err
	}
	for _, row := range rows {
		scope.connections = append(scope.connections, row.ID)
	}
	for _, row := range rows[:min(len(rows), searchRepositoryWindow)] {
		cursor.Repository = row.ID
		scope.scanned++
		if (githubactions.Repository{Owner: row.Owner, Name: row.Name, ID: row.RepositoryID}).Validate() != nil {
			continue
		}
		row.URL = "https://github.com/" + row.Owner + "/" + row.Name
		row.MatchedFields = query.matches([]searchField{{"repository owner", row.Owner, false}, {"repository name", row.Name, false}, {"repository", row.Owner + "/" + row.Name, false}, {"repository URL", row.URL, false}, {"repository ID", strconv.FormatInt(row.RepositoryID, 10), false}})
		if len(row.MatchedFields) == 0 {
			continue
		}
		row.Imports = []SearchRepositoryImport{}
		if features.Enabled(tx, features.Ansible, s.AutomationEnabledDefault) && authorization.New(tx).All(actor, row.ServerID, "ansible.projects.read") {
			scope.importHosts = append(scope.importHosts, row.ServerID)
			var imports []SearchRepositoryImport
			if err := tx.Table("ansible_revisions AS revision").
				Select("project.id AS project_id, project.name AS project_name, revision.id AS revision_id, revision.source_commit_sha AS commit_sha, revision.created_at").
				Joins("JOIN ansible_projects project ON project.id=revision.project_id AND project.server_id=revision.server_id").
				Where("project.server_id=? AND project.archived=0 AND revision.source_connection_id=? AND revision.source_repository_id=?", row.ServerID, row.ID, row.RepositoryID).
				Order("revision.created_at DESC, revision.id DESC").Limit(repositoryImportLimit + 1).Scan(&imports).Error; err != nil {
				return nil, scope, err
			}
			if len(imports) > repositoryImportLimit {
				row.ImportsLimited = true
				imports = imports[:repositoryImportLimit]
			}
			for _, item := range imports {
				if validRepositorySearchID(item.ProjectID) && validRepositorySearchID(item.RevisionID) && githubactions.ValidCommitSHA(item.CommitSHA) {
					row.Imports = append(row.Imports, item)
				}
			}
		}
		result = append(result, row)
		if len(result) == limit {
			break
		}
	}
	cursor.RepositoriesDone = scope.scanned == len(rows)
	return result, scope, nil
}

// Recheck the entire scanned scope, not just matches: counts and cursor progress
// must not reveal a module whose permission or tool flag was revoked mid-read.
func (s *Service) checkRepositorySearchScope(ctx context.Context, actor string, scope repositorySearchScope) error {
	tx := s.DB.WithContext(ctx)
	if len(scope.connections) > 0 {
		if !features.Enabled(tx, features.GitHub, s.AutomationEnabledDefault) {
			return authorization.ErrDenied
		}
		var count int64
		if err := repositorySearchRows(tx, actor, explorerServers(tx, actor), scope.shared).
			Where("id IN ?", scope.connections).Count(&count).Error; err != nil {
			return err
		}
		if count != int64(len(scope.connections)) {
			return authorization.ErrDenied
		}
	}
	if len(scope.importHosts) > 0 {
		if !features.Enabled(tx, features.Ansible, s.AutomationEnabledDefault) {
			return authorization.ErrDenied
		}
		for _, host := range scope.importHosts {
			if !authorization.New(tx).All(actor, host, "servers.read", "inventory.read", "github.actions.read", "ansible.projects.read") {
				return authorization.ErrDenied
			}
		}
	}
	return nil
}
