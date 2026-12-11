package githubactions

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"

	"github.com/xmahdi1/nexus/internal/auth"
)

type PipelineActivityInput struct {
	Path         string `json:"path"`
	Branch       string `json:"branch"`
	PullRequests bool   `json:"pullRequests"`
	RunID        int64  `json:"runId,omitempty"`
}

type PipelineStep struct {
	Name       string  `json:"name"`
	Number     int     `json:"number"`
	Status     string  `json:"status"`
	Conclusion *string `json:"conclusion"`
}

type PipelineJob struct {
	Job
	Steps []PipelineStep `json:"steps"`
}

type PipelineActivity struct {
	Installed bool          `json:"installed"`
	Runs      []Run         `json:"runs"`
	Selected  *Run          `json:"selected,omitempty"`
	Jobs      []PipelineJob `json:"jobs"`
}

func (s *Service) PipelineActivity(ctx context.Context, a *auth.Access, server, id string, input PipelineActivityInput) (PipelineActivity, error) {
	if !validWorkflowPath(input.Path) || !validBranch(input.Branch) || (input.RunID != 0 && !validID(input.RunID)) {
		return PipelineActivity{}, ErrInput
	}
	const permission = "github.actions.read"
	row, token, err := s.operationToken(ctx, a, server, id, permission, false, false)
	if err != nil {
		return PipelineActivity{}, err
	}
	defer token.Clear()
	result, err := s.Client.pipelineActivity(ctx, row.repository(), token, input)
	if check := s.currentConnection(a, row, false, permission); check != nil {
		return PipelineActivity{}, check
	}
	return result, err
}

func (c *Client) pipelineActivity(ctx context.Context, repo Repository, token *Token, input PipelineActivityInput) (PipelineActivity, error) {
	if !c.valid(token) || token.repository != repo {
		return PipelineActivity{}, ErrDenied
	}
	result := PipelineActivity{Runs: []Run{}, Jobs: []PipelineJob{}}
	var workflow Workflow
	api := repo.path() + "/actions/workflows/" + url.PathEscape(path.Base(input.Path))
	code, err := c.request(ctx, "GET", api, token.value, nil, &workflow)
	if code == http.StatusNotFound {
		return result, nil
	}
	if err != nil || code != http.StatusOK || !validID(workflow.ID) || workflow.Path != input.Path {
		return PipelineActivity{}, ErrUnavailable
	}
	result.Installed = true
	query := url.Values{"per_page": {"12"}}
	if input.PullRequests {
		query.Set("event", "pull_request")
	} else {
		query.Set("branch", input.Branch)
	}
	var page RunPage
	code, err = c.request(ctx, "GET", fmt.Sprintf("%s/actions/workflows/%d/runs?%s", repo.path(), workflow.ID, query.Encode()), token.value, nil, &page)
	if err != nil || code != http.StatusOK || len(page.Runs) > 12 || page.Total < 0 {
		return PipelineActivity{}, ErrUnavailable
	}
	for i := range page.Runs {
		run := &page.Runs[i]
		if !validRun(*run) || !validID(run.RunAttempt) || run.WorkflowID != workflow.ID ||
			(input.PullRequests && run.Event != "pull_request") ||
			(!input.PullRequests && (run.HeadBranch != input.Branch || run.Event == "pull_request")) {
			continue
		}
		result.Runs = append(result.Runs, *run)
		if (input.RunID == 0 && result.Selected == nil) || run.ID == input.RunID {
			result.Selected = run
		}
	}
	if result.Selected == nil {
		return result, nil
	}

	run := result.Selected
	var jobs struct {
		Total int           `json:"total_count"`
		Jobs  []PipelineJob `json:"jobs"`
	}
	code, err = c.request(ctx, "GET", fmt.Sprintf("%s/actions/runs/%d/attempts/%d/jobs?per_page=50", repo.path(), run.ID, run.RunAttempt), token.value, nil, &jobs)
	if err != nil || code != http.StatusOK || jobs.Total < 0 || len(jobs.Jobs) > 50 {
		return PipelineActivity{}, ErrUnavailable
	}
	for _, job := range jobs.Jobs {
		if !validID(job.ID) || job.RunID != run.ID || len(job.Name) > 256 || len(job.Status) > 40 ||
			(job.Conclusion != nil && len(*job.Conclusion) > 40) || len(job.Steps) > 150 {
			return PipelineActivity{}, ErrUnavailable
		}
		for _, step := range job.Steps {
			if step.Number < 1 || len(step.Name) > 256 || len(step.Status) > 40 ||
				(step.Conclusion != nil && len(*step.Conclusion) > 40) {
				return PipelineActivity{}, ErrUnavailable
			}
		}
	}
	if jobs.Jobs != nil {
		result.Jobs = jobs.Jobs
	}
	return result, nil
}
