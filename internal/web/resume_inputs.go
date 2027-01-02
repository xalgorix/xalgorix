package web

import (
	"errors"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/tools/codesearch"
)

// errNoAllowedTargets refuses the resume of a saved queue whose targets are
// all blocked. Running it would end as "finished" without testing anything.
var errNoAllowedTargets = errors.New("none of the saved targets may be scanned (local addresses or the dashboard itself)")

// stopReasonNoAllowedTargets marks a new scan that failed for that reason.
const stopReasonNoAllowedTargets = "no_allowed_targets"

// scanModelChoice is the model provider a scan was started with, where it
// differs from the configured one.
type scanModelChoice struct {
	Model, APIKey, APIBase, ProviderProfile string
}

func (r ScanRequest) modelChoice() scanModelChoice {
	return scanModelChoice{Model: r.Model, APIKey: r.APIKey, APIBase: r.APIBase, ProviderProfile: r.ProviderProfile}
}

func (r *ScanRequest) setModelChoice(c scanModelChoice) {
	r.Model, r.APIKey, r.APIBase, r.ProviderProfile = c.Model, c.APIKey, c.APIBase, c.ProviderProfile
}

// scanSecretMarks says which secrets a scan was started with. The secrets stay
// in memory only, so after a restart the saved marks are all that is left, and
// the scan can say what it goes on without (see lostSecrets).
type scanSecretMarks struct {
	Login       bool `json:"login,omitempty"`
	SecondLogin bool `json:"second_login,omitempty"`
	SourceURL   bool `json:"source_url,omitempty"`
	ModelKey    bool `json:"model_key,omitempty"`
}

func (m scanSecretMarks) or(other scanSecretMarks) scanSecretMarks {
	return scanSecretMarks{
		Login:       m.Login || other.Login,
		SecondLogin: m.SecondLogin || other.SecondLogin,
		SourceURL:   m.SourceURL || other.SourceURL,
		ModelKey:    m.ModelKey || other.ModelKey,
	}
}

// lostSecrets returns the secrets the scan was started with and no longer has.
func (r ScanRequest) lostSecrets() scanSecretMarks {
	return scanSecretMarks{
		Login:       r.hadSecrets.Login && r.TargetAuth == "",
		SecondLogin: r.hadSecrets.SecondLogin && r.TargetAuthSecondary == "",
		SourceURL:   r.hadSecrets.SourceURL && withoutURLSecrets(r.SourceRepo) == r.SourceRepo,
		ModelKey:    r.hadSecrets.ModelKey && r.modelChoice() == scanModelChoice{},
	}
}

// saveInputs keeps what the scan was started with, apart from secrets: those
// are never written to disk, only marked. A scan with its own model key keeps
// nothing of its model choice, because model, address and profile belong to
// that key and would fail, or reach somewhere else, with another one.
func (state *QueueState) saveInputs(req ScanRequest) {
	state.ScanContext = req.ScanContext
	state.SourceRepo = withoutURLSecrets(req.SourceRepo)
	state.LoopbackPorts = append([]int(nil), req.allowLoopbackPorts...)
	switch req.codeScanMode {
	case agent.CodeScanReview:
		state.CodeScan = "review"
	case agent.CodeScanProvision:
		state.CodeScan = "provision"
	}
	ownModelKey := req.APIKey != "" || withoutURLSecrets(req.APIBase) != req.APIBase
	if !ownModelKey {
		state.Model, state.APIBase, state.ProviderProfile = req.Model, req.APIBase, req.ProviderProfile
	}
	state.HadSecrets = req.hadSecrets.or(scanSecretMarks{
		Login:       strings.TrimSpace(req.TargetAuth) != "",
		SecondLogin: strings.TrimSpace(req.TargetAuthSecondary) != "",
		SourceURL:   state.SourceRepo != req.SourceRepo,
		ModelKey:    ownModelKey,
	})
}

// restoreInputs is the reverse of saveInputs.
func (state *QueueState) restoreInputs(req *ScanRequest) {
	req.ScanContext = state.ScanContext
	req.SourceRepo = state.SourceRepo
	req.allowLoopbackPorts = append([]int(nil), state.LoopbackPorts...)
	switch state.CodeScan {
	case "review":
		req.codeScanMode = agent.CodeScanReview
	case "provision":
		req.codeScanMode = agent.CodeScanProvision
	}
	req.setModelChoice(scanModelChoice{Model: state.Model, APIBase: state.APIBase, ProviderProfile: state.ProviderProfile})
	req.hadSecrets = state.HadSecrets
}

// withoutURLSecrets returns raw without the parts of a URL that can carry a
// secret: the user info, the query and the fragment. The user name of an ssh
// remote ("git") is not one. A local path and an scp-style git remote are
// returned as they are, and a URL that cannot be read is dropped.
func withoutURLSecrets(raw string) string {
	if !strings.Contains(raw, "://") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	user := u.User
	if user != nil {
		u.User = nil
		if strings.EqualFold(u.Scheme, "ssh") {
			u.User = url.User(user.Username())
		}
	}
	_, hasPassword := user.Password()
	if (user == nil || u.User != nil && !hasPassword) && u.RawQuery == "" && u.Fragment == "" {
		return raw
	}
	u.RawQuery, u.ForceQuery = "", false
	u.Fragment, u.RawFragment = "", ""
	return u.String()
}

// withoutDefaultsForLostSecrets returns cfg without the global target logins
// and source that the scan had its own instead of. Falling back to them would
// send another account to this target, or read another application's source.
func withoutDefaultsForLostSecrets(req ScanRequest, cfg *config.Config) *config.Config {
	lost := req.lostSecrets()
	dropSource := lost.SourceURL && req.SourceRepo == ""
	if cfg == nil || !lost.Login && !lost.SecondLogin && !dropSource {
		return cfg
	}
	c := *cfg
	if lost.Login {
		c.TargetAuth = ""
	}
	if lost.Login || lost.SecondLogin {
		c.TargetAuthSecondary = ""
	}
	if dropSource {
		c.SourceRepo = ""
	}
	return &c
}

// failQueueWithoutTargets fails a new scan whose targets are all blocked. It
// would otherwise end as "finished", which reads as a clean result.
func (s *Server) failQueueWithoutTargets(run *multiScanRun) {
	log.Printf("[scan] %s has no target that may be scanned; marking it failed", run.instanceID)
	run.instance.mu.Lock()
	if run.instance.Status == "pending" {
		run.instance.Status = "failed"
		run.instance.StopReason = stopReasonNoAllowedTargets
	}
	run.instance.mu.Unlock()
	s.broadcastToInstance(run.instanceID, WSEvent{Type: "error", Content: "Nothing was scanned: all targets are local addresses or the dashboard itself."})
}

// reportLostSecrets says in the scan's log what the session goes on without.
func (s *Server) reportLostSecrets(sess *scanSession) {
	lost := sess.lostSecrets
	var notices []string
	if lost.Login {
		notices = append(notices, "The login of this scan is gone: logins are never saved to disk, and the scanner was restarted. The scan goes on signed out. To test the pages behind the login, start a new scan with it.")
	}
	if lost.SecondLogin {
		notices = append(notices, "The login of the second account is gone: logins are never saved to disk, and the scanner was restarted. Access between the two accounts is not compared any more.")
	}
	if lost.ModelKey {
		notices = append(notices, "The model key entered for this scan is gone: keys are never saved with a scan, and the scanner was restarted. The scan goes on with the model provider from the settings.")
	}
	if lost.SourceURL && !reuseClonedSource(sess) {
		notices = append(notices, "The credentials in the address of the source repository are gone: they are never saved to disk, and the scanner was restarted. The source is fetched without them.")
	}
	for _, notice := range notices {
		s.processEvent(agent.Event{Type: "error", Content: notice, Timestamp: time.Now()}, sess)
	}
}

// reuseClonedSource points the session at the source that an earlier run of
// the same session cloned, if it is still in the scan's folder. Without the
// credentials from the repository's address it cannot be cloned again.
func reuseClonedSource(sess *scanSession) bool {
	dir := filepath.Join(sess.scanDir, "source")
	for _, path := range []string{dir, filepath.Join(dir, ".git")} {
		if info, err := os.Lstat(path); err != nil || !info.IsDir() {
			return false
		}
	}
	codesearch.SetSourceRoot(sess.sctx.ID, dir)
	log.Printf("[RESUME] %s: using the source cloned before the restart", sess.id)
	return true
}

// lostLoginInstruction tells the agent that the scan is signed out, so that it
// neither looks for a session it once had nor reads the change as a finding.
func lostLoginInstruction(lost scanSecretMarks) string {
	if !lost.Login {
		return ""
	}
	return "## LOGIN NO LONGER AVAILABLE\nThis scan was started with a login that was lost in a restart. Requests are now signed out, so earlier notes about signed-in pages no longer match what you get. Do not report the difference as a finding. Test everything that is reachable signed out, and close work that needs the login as blocked_missing_auth."
}
