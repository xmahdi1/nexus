package githubactions

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestWorkflowBranchesAreReadOnlyAndRepositoryScoped(t *testing.T) {
	c, _, repo, _ := fixture(t)
	token := &Token{value: "fixture", ExpiresAt: c.now().Add(time.Hour), repository: repo, scope: "workflows"}
	reads := 0
	c.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != repo.path()+"/branches" || r.URL.Query().Get("per_page") != "50" {
			t.Fatal("unexpected branch request", r.Method, r.URL)
		}
		reads++
		return response(200, `[{"name":"main"},{"name":"release/next"},{"name":"refs/heads/invalid"}]`), nil
	})
	branches, err := c.workflowBranches(t.Context(), repo, token)
	if err != nil || strings.Join(branches, ",") != "main,release/next" {
		t.Fatal(branches, err)
	}
	other := repo
	other.Name = "other"
	if _, err := c.workflowBranches(t.Context(), other, token); err != ErrDenied || reads != 1 {
		t.Fatal("token used for another repository", err, reads)
	}
}

func TestPipelineActivityBindsJobsToWorkflowAndAttempt(t *testing.T) {
	c, _, repo, _ := fixture(t)
	token := &Token{value: "fixture", ExpiresAt: c.now().Add(time.Hour), repository: repo, scope: "actions"}
	sha := strings.Repeat("a", 40)
	picked := PipelineActivityInput{Path: ".github/workflows/build.yml", Branch: "main", RunID: 125}
	jobReads := 0
	c.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch strings.TrimPrefix(r.URL.Path, repo.path()) {
		case "/actions/workflows/build.yml":
			return response(200, `{"id":7,"path":".github/workflows/build.yml"}`), nil
		case "/actions/workflows/7/runs":
			if r.URL.Query().Get("branch") != "main" || r.URL.Query().Get("per_page") != "12" {
				t.Fatal("configured branch or limit lost")
			}
			run := func(id, workflow int64, branch string) Run {
				return Run{ID: id, WorkflowID: workflow, RunAttempt: 2, Status: "in_progress", HeadSHA: sha, HeadBranch: branch, Event: "push"}
			}
			body, _ := json.Marshal(RunPage{Total: 3, Runs: []Run{run(124, 9, "main"), run(125, 7, "main"), run(126, 7, "other")}})
			return response(200, string(body)), nil
		case "/actions/runs/125/attempts/2/jobs":
			jobReads++
			return response(200, `{"total_count":1,"jobs":[{"id":12,"run_id":125,"name":"verify","status":"in_progress","steps":[{"number":1,"name":"Run tests","status":"completed","conclusion":"success"}]}]}`), nil
		default:
			t.Fatal("unexpected provider read", r.URL.Path)
			return nil, nil
		}
	})
	value, err := c.pipelineActivity(t.Context(), repo, token, picked)
	if err != nil || len(value.Runs) != 1 || value.Selected == nil || value.Selected.ID != 125 ||
		len(value.Jobs) != 1 || len(value.Jobs[0].Steps) != 1 || value.Jobs[0].Steps[0].Name != "Run tests" {
		t.Fatal(value, err)
	}
	picked.RunID = 124
	value, err = c.pipelineActivity(t.Context(), repo, token, picked)
	if err != nil || value.Selected != nil || jobReads != 1 {
		t.Fatal("unrelated run was used", value, err, jobReads)
	}
}

func TestWorkflowCreationUsesReviewedMissingFile(t *testing.T) {
	c, _, repo, _ := fixture(t)
	token := &Token{value: "fixture", ExpiresAt: c.now().Add(time.Hour), repository: repo, scope: "workflows", write: true}
	base := strings.Repeat("a", 40)
	blob := strings.Repeat("b", 40)
	commit := strings.Repeat("c", 40)
	const workflow = ".github/workflows/build.yml"
	c.transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodGet:
			if strings.Contains(r.URL.Path, "/git/ref/") {
				return response(200, `{"ref":"refs/heads/main","object":{"type":"commit","sha":"`+base+`"}}`), nil
			}
			if r.URL.Path != repo.path()+"/contents/"+workflow || r.URL.Query().Get("ref") != base {
				t.Fatal("workflow lookup escaped its path or base")
			}
			return response(404, `{}`), nil
		case http.MethodPut:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if _, found := body["sha"]; found || r.URL.Path != repo.path()+"/contents/"+workflow {
				t.Fatal("create was sent as an update or used a different file")
			}
			return response(201, `{"content":{"sha":"`+blob+`","path":"`+workflow+`"},"commit":{"sha":"`+commit+`","parents":[{"sha":"`+base+`"}]}}`), nil
		default:
			t.Fatal("unexpected method", r.Method)
			return nil, nil
		}
	})
	file, err := c.ReadWorkflow(t.Context(), repo, token, "main", workflow, true)
	if err != nil || !file.Missing || file.BlobSHA != "" || file.BaseSHA != base {
		t.Fatal(file, err)
	}
	input := WorkflowEdit{BaseBranch: "main", BaseSHA: base, Path: workflow, Title: "Add app workflow", Content: "name: Build\n", Missing: true}
	out, err := c.writeWorkflowOnce(t.Context(), repo, token, "nexus/workflows/"+strings.Repeat("d", 32), input, func() bool { return true })
	if err != nil || out != commit {
		t.Fatal(out, err)
	}
	input.BlobSHA = blob
	if input.Validate() == nil {
		t.Fatal("a missing file cannot have a reviewed blob")
	}
}
