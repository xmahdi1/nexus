package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/xmahdi1/nexus/internal/audit"
	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	nexusssh "github.com/xmahdi1/nexus/internal/ssh"
	gossh "golang.org/x/crypto/ssh"
)

const proxyReviewWindow = 10 * time.Minute

type advancedRequest struct {
	ID     string       `json:"id,omitempty"`
	Action string       `json:"action"`
	Rule   advancedRule `json:"rule"`
	Review string       `json:"review,omitempty"`
}

type savedAdvanced struct {
	Rule     advancedRule `json:"rule"`
	Fragment string       `json:"fragment"`
}

type pendingProxy struct {
	Operation string        `json:"operation"`
	Action    string        `json:"action"`
	Candidate savedAdvanced `json:"candidate"`
	Digest    string        `json:"digest"`
	Absent    bool          `json:"absent"`
}

type preparedProxy struct {
	savedAdvanced
	Files       proxyFiles
	Before      string
	After       string
	Certificate proxyCertificate
	CertGuard   string
}

func markAdvanced(row *models.ProxyRule) {
	row.Advanced = row.AdvancedConfig != "" || row.AdvancedPending != ""
	row.Pending = row.AdvancedPending != ""
}

func (h *Handler) beginProxyWrite(w http.ResponseWriter, server string) func() {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if h.writing[server] {
		writeErr(w, "Another proxy change is in progress.", 409)
		return nil
	}
	if h.writing == nil {
		h.writing = map[string]bool{}
	}
	h.writing[server] = true
	return func() {
		h.writeMu.Lock()
		delete(h.writing, server)
		h.writeMu.Unlock()
	}
}

func (h *Handler) advancedDomainConflict(server, domain, except string) bool {
	var count int64
	return h.db.Model(&models.ProxyRule{}).Where("server_id=? AND lower(domain)=lower(?) AND id<>?", server, domain, except).
		Where("advanced_config<>'' OR advanced_pending<>''").Count(&count).Error != nil || count != 0
}

func (h *Handler) advancedAllowed(access *auth.Access, server string) bool {
	if !access.AuthorizedNow() || len(h.encKey) != 32 {
		return false
	}
	grants := authorization.New(h.db)
	protected, err := grants.Protected(server)
	return err == nil && (!protected || access.RecentMFA()) && grants.All(access.User.ID, server, "proxy.manage", "secrets.use")
}

func (h *Handler) AdvancedRule(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	server, id := chi.URLParam(r, "id"), chi.URLParam(r, "ruleId")
	if !h.advancedAllowed(access, server) {
		writeErr(w, "Proxy management access is required.", 403)
		return
	}
	var row models.ProxyRule
	if h.db.First(&row, "id=? AND server_id=?", id, server).Error != nil {
		writeErr(w, "Proxy rule not found.", 404)
		return
	}
	var saved savedAdvanced
	var pending pendingProxy
	switch {
	case row.AdvancedPending != "" && json.Unmarshal([]byte(row.AdvancedPending), &pending) == nil:
		saved = pending.Candidate
	case row.AdvancedConfig != "" && json.Unmarshal([]byte(row.AdvancedConfig), &saved) == nil:
	default:
		writeErr(w, "This rule still uses the basic form.", 409)
		return
	}
	writeJSON(w, map[string]any{"rule": saved.Rule, "pending": row.AdvancedPending != ""}, 200)
}

func (h *Handler) inspectAdvanced(run func(string) (string, error), row models.ProxyRule, input advancedRequest) (preparedProxy, error) {
	var prepared preparedProxy
	var err error
	prepared.Rule = input.Rule
	prepared.Files, err = readProxyFiles(run, input.Rule.Engine, input.ID)
	if err != nil {
		return prepared, err
	}
	prepared.Certificate, prepared.CertGuard, err = checkedCertificate(run, input.Rule)
	if err != nil && input.Action != "delete" {
		return prepared, err
	}
	if input.Action == "delete" {
		prepared.Certificate, prepared.CertGuard = proxyCertificate{}, ""
	}
	if row.ID != "" {
		switch {
		case row.AdvancedConfig != "":
			var saved savedAdvanced
			if json.Unmarshal([]byte(row.AdvancedConfig), &saved) != nil || saved.Fragment == "" {
				return prepared, errProxyOwnership
			}
			prepared.Before = saved.Fragment
		case row.ProxyType == "nginx" && !row.SSLEnabled:
			prepared.Before = nginxConfig(row.Domain, row.Target)
			if prepared.Files.Content == prepared.Before+"\n" {
				prepared.Before += "\n"
			}
		case row.ProxyType == "caddy":
			prepared.Before = strings.TrimPrefix(caddyBlock(row.Domain, row.Target), "\n")
		default:
			return prepared, errors.New("certificate-managed nginx rules need a separately reviewed replacement")
		}
	}
	candidate := ""
	if input.Action != "delete" {
		candidate = input.Rule.render(input.ID)
		if input.Rule.Engine == "caddy" {
			candidate = "# nexus rule " + input.ID + " begin\n" + candidate + "# nexus rule " + input.ID + " end\n"
		}
	}
	prepared.Fragment = candidate
	if input.Rule.Engine == "nginx" {
		if (row.ID == "" && prepared.Files.Present) ||
			(row.ID != "" && (!prepared.Files.Present || prepared.Files.Content != prepared.Before)) {
			return prepared, errProxyOwnership
		}
		prepared.After = candidate
	} else if input.Action == "create" {
		if strings.Contains(prepared.Files.Content, "# nexus rule "+input.ID+" ") {
			return prepared, errProxyOwnership
		}
		prepared.After = prepared.Files.Content
		if len(prepared.After) != 0 && !strings.HasSuffix(prepared.After, "\n") {
			prepared.After += "\n"
		}
		prepared.After += "\n" + candidate
	} else {
		at := strings.Index(prepared.Files.Content, prepared.Before)
		if at < 0 || strings.Count(prepared.Files.Content, prepared.Before) != 1 || (at > 0 && prepared.Files.Content[at-1] != '\n') {
			return prepared, errProxyOwnership
		}
		prepared.After = prepared.Files.Content[:at] + candidate + prepared.Files.Content[at+len(prepared.Before):]
	}
	if len(prepared.After) > proxyFileLimit {
		return prepared, errors.New("the resulting configuration is too large")
	}
	return prepared, nil
}

func (h *Handler) proxyReview(access *auth.Access, server string, input advancedRequest, prepared preparedProxy, expiry int64) string {
	expires := strconv.FormatInt(expiry, 10)
	input.Review = ""
	data, _ := json.Marshal(input)
	digest := hmac.New(sha256.New, h.encKey)
	for _, field := range []string{
		"nexus:advanced-proxy:v1", expires, access.Session.ID, server, string(data),
		prepared.Files.guard(), proxyDigest(prepared.After), prepared.Certificate.Digest,
	} {
		fmt.Fprintf(digest, "%d:%s", len(field), field)
	}
	return expires + "." + hex.EncodeToString(digest.Sum(nil))
}

func (h *Handler) ServeAdvanced(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	server := chi.URLParam(r, "id")
	access, _ := auth.FromContext(r.Context())
	if !h.advancedAllowed(access, server) {
		writeErr(w, "Proxy management access is required.", 403)
		return
	}
	var input advancedRequest
	decode := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decode.DisallowUnknownFields()
	if decode.Decode(&input) != nil || (input.Action != "create" && input.Action != "update" && input.Action != "delete") {
		writeErr(w, "Choose a valid proxy operation.", 400)
		return
	}
	preview := strings.HasSuffix(r.URL.Path, "/preview")
	if !preview {
		release := h.beginProxyWrite(w, server)
		if release == nil {
			return
		}
		defer release()
	}
	var row models.ProxyRule
	if input.Action == "create" {
		var err error
		if input.ID == "" && preview {
			input.ID, err = audit.NewID()
		}
		if err != nil || len(input.ID) != 32 || !advancedID.MatchString(input.ID) {
			writeErr(w, "Preview this rule before applying it.", 400)
			return
		}
	} else {
		if !advancedID.MatchString(input.ID) || h.db.First(&row, "id=? AND server_id=?", input.ID, server).Error != nil {
			writeErr(w, "Proxy rule not found.", 404)
			return
		}
		if row.AdvancedPending != "" {
			writeErr(w, "Reconcile the unfinished change first.", 409)
			return
		}
		if input.Action == "delete" {
			var saved savedAdvanced
			if row.AdvancedConfig == "" || json.Unmarshal([]byte(row.AdvancedConfig), &saved) != nil {
				writeErr(w, "Choose an advanced rule.", 409)
				return
			}
			input.Rule = saved.Rule
		}
		if input.Rule.Engine != row.ProxyType {
			writeErr(w, "Create a replacement rule to change engines.", 409)
			return
		}
	}
	if err := input.Rule.normalize(); err != nil {
		writeErr(w, err.Error(), 400)
		return
	}
	if input.Action != "delete" {
		var count int64
		if err := h.db.Model(&models.ProxyRule{}).Where("server_id=? AND lower(domain)=? AND id<>?", server, input.Rule.Domain, input.ID).Count(&count).Error; err != nil || count != 0 {
			writeErr(w, "This server already has a rule for that domain.", 409)
			return
		}
	}
	send, err := h.sshInput(r.Context(), server)
	if err != nil {
		writeErr(w, "Could not connect to the proxy host.", 502)
		return
	}
	run := func(command string) (string, error) { return send(command, "") }
	prepared, err := h.inspectAdvanced(run, row, input)
	if err != nil {
		writeErr(w, err.Error(), 409)
		return
	}
	if !h.advancedAllowed(access, server) {
		writeErr(w, "Proxy access changed.", 403)
		return
	}
	now := time.Now().UTC()
	if preview {
		token := h.proxyReview(access, server, input, prepared, now.Add(proxyReviewWindow).Unix())
		response := map[string]any{"id": input.ID, "before": prepared.Before, "after": prepared.Fragment, "review": token}
		if prepared.Certificate.Name != "" {
			response["certificate"] = prepared.Certificate
		}
		writeJSON(w, response, 200)
		return
	}
	expiryText, _, found := strings.Cut(input.Review, ".")
	expiry, err := strconv.ParseInt(expiryText, 10, 64)
	if !found || err != nil || expiry <= now.Unix() || expiry > now.Add(proxyReviewWindow).Unix() ||
		!hmac.Equal([]byte(input.Review), []byte(h.proxyReview(access, server, input, prepared, expiry))) {
		writeErr(w, "The review expired or the proxy files changed. Preview the current rule.", 409)
		return
	}
	h.applyAdvanced(w, r, access, server, row, input, prepared, send)
}

func receiptPath(id, operation string) string {
	return "/run/nexus-proxy-" + id + "-" + operation + ".receipt"
}

func (h *Handler) applyAdvanced(w http.ResponseWriter, r *http.Request, access *auth.Access, server string, row models.ProxyRule, input advancedRequest, prepared preparedProxy, send func(string, string) (string, error)) {
	operation, err := audit.NewID()
	pending := pendingProxy{Operation: operation, Action: input.Action, Candidate: prepared.savedAdvanced,
		Digest: proxyDigest(prepared.After), Absent: input.Action == "delete" && input.Rule.Engine == "nginx"}
	data, _ := json.Marshal(pending)
	if err != nil {
		writeErr(w, "Could not reserve the proxy change.", 503)
		return
	}
	if input.Action == "create" {
		row = models.ProxyRule{ID: input.ID, ServerID: server, Domain: input.Rule.Domain, ProxyType: input.Rule.Engine, CreatedAt: time.Now().UTC(), AdvancedPending: string(data)}
		err = h.db.Create(&row).Error
	} else {
		err = h.db.Model(&row).Where("advanced_pending=''").Update("advanced_pending", string(data)).Error
	}
	if err != nil {
		writeErr(w, "Could not reserve the proxy change.", 409)
		return
	}
	audit.MarkResource(r.Context(), "proxy_rule", row.ID)
	file := prepared.Files
	paths := []string{file.Path}
	validate := "caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1"
	reload := "caddy reload --config /etc/caddy/Caddyfile >/dev/null 2>&1"
	if file.Link != "" {
		paths = append(paths, file.Link)
		validate = `nginx_result=$(nginx -t 2>&1) && ! printf '%s' "$nginx_result" | grep -qi 'conflicting server name'`
		reload = "nginx -s reload >/dev/null 2>&1"
	}
	receipt := receiptPath(row.ID, operation)
	hook := configurationHooks{
		check: file.guard() + prepared.CertGuard,
		committed: "[ ! -e " + shellQuote(receipt) + " ] && [ ! -L " + shellQuote(receipt) + " ] && " +
			"printf '%s' " + shellQuote(operation) + " > " + shellQuote(receipt) + " || exit 1",
	}
	if !h.advancedAllowed(access, server) {
		h.cancelAdvanced(row, pending)
		writeErr(w, "Proxy access changed.", 403)
		return
	}
	command := configurationTransaction(paths, file.change(input.Action == "delete"), validate, reload,
		"/run/nexus-proxy.lock", "/tmp/nexus-proxy-recovery.XXXXXXXXXX", hook)
	_, err = send(command, prepared.After)
	var exit *gossh.ExitError
	if err != nil {
		if errors.Is(err, nexusssh.ErrRemoteUnknown) || (errors.As(err, &exit) && (exit.ExitStatus() == 73 || exit.ExitStatus() == 74)) {
			writeErr(w, "The proxy result is uncertain. Reconcile this change before trying again.", 502)
			return
		}
		h.cancelAdvanced(row, pending)
		writeErr(w, "The proxy rejected this change. Review the current configuration.", 409)
		return
	}
	if err := h.finishAdvanced(&row, pending); err != nil {
		writeErr(w, "The proxy changed but its record needs reconciliation.", 502)
		return
	}
	_, _ = send("rm -f -- "+shellQuote(receipt), "")
	if input.Action == "delete" {
		w.WriteHeader(204)
		return
	}
	writeJSON(w, row, 200)
}

func (h *Handler) cancelAdvanced(row models.ProxyRule, pending pendingProxy) {
	if pending.Action == "create" {
		h.db.Delete(&row)
	} else {
		h.db.Model(&row).Update("advanced_pending", "")
	}
}

func (h *Handler) finishAdvanced(row *models.ProxyRule, pending pendingProxy) error {
	if pending.Action == "delete" {
		return h.db.Delete(row).Error
	}
	data, _ := json.Marshal(pending.Candidate)
	config := pending.Candidate.Rule
	row.AdvancedConfig, row.AdvancedPending = string(data), ""
	row.Domain, row.ProxyType, row.SSLEnabled = config.Domain, config.Engine, config.TLS != "http"
	row.Target = "Redirect"
	for _, route := range config.Routes {
		if len(route.Upstreams) != 0 {
			row.Target = route.Upstreams[0]
			break
		}
	}
	markAdvanced(row)
	return h.db.Save(row).Error
}

func (h *Handler) ReconcileAdvanced(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	access, _ := auth.FromContext(r.Context())
	server, id := chi.URLParam(r, "id"), chi.URLParam(r, "ruleId")
	if !h.advancedAllowed(access, server) {
		writeErr(w, "Proxy management access is required.", 403)
		return
	}
	release := h.beginProxyWrite(w, server)
	if release == nil {
		return
	}
	defer release()
	var row models.ProxyRule
	var pending pendingProxy
	if !advancedID.MatchString(id) || h.db.First(&row, "id=? AND server_id=?", id, server).Error != nil ||
		json.Unmarshal([]byte(row.AdvancedPending), &pending) != nil || len(pending.Operation) != 32 ||
		!advancedID.MatchString(pending.Operation) {
		writeErr(w, "An unfinished proxy change was not found.", 409)
		return
	}
	run, err := h.ssh(r.Context(), server)
	if err != nil {
		writeErr(w, "Could not connect to the proxy host.", 502)
		return
	}
	files, err := readProxyFiles(run, row.ProxyType, id)
	if err != nil || pending.Absent == files.Present || proxyDigest(files.Content) != pending.Digest {
		writeErr(w, "The reviewed result could not be verified on the host.", 409)
		return
	}
	receipt := receiptPath(id, pending.Operation)
	check := files.guard() + "[ -f " + shellQuote(receipt) + " ] && [ ! -L " + shellQuote(receipt) + " ] && " +
		"[ \"$(cat -- " + shellQuote(receipt) + ")\" = " + shellQuote(pending.Operation) + " ]"
	if _, err := run("flock -sn /run/nexus-proxy.lock sh -c " + shellQuote(check)); err != nil ||
		!h.advancedAllowed(access, server) || h.finishAdvanced(&row, pending) != nil {
		writeErr(w, "Inspect the proxy and its private recovery backup before changing this rule.", 409)
		return
	}
	_, _ = run("rm -f -- " + shellQuote(receipt))
	w.WriteHeader(204)
}
