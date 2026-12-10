package codesearch

import (
	"errors"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestResolveSourceWithUntrustedRefusesNonHTTPReferences(t *testing.T) {
	local := t.TempDir() // an existing directory must not be opened in place
	for _, repo := range []string{
		local,
		"/srv/app.git",
		"./app.git",
		"file:///srv/app.git",
		"ssh://git@github.com/org/app.git",
		"git@github.com:org/app.git",
		"ext::sh -c id",
		"HTTPS://github.com/org/app.git",
		"https://",
		"https://-oProxyCommand=id/app.git",
	} {
		dest := filepath.Join(t.TempDir(), "source")
		root, err := ResolveSourceWith(repo, dest, CloneOptions{Untrusted: true, Proxy: "http://127.0.0.1:9"})
		if !errors.Is(err, errUntrustedSourceURL) {
			t.Errorf("untrusted %q: err = %v, want errUntrustedSourceURL", repo, err)
		}
		if root != "" {
			t.Errorf("untrusted %q resolved to %q", repo, root)
		}
		if _, statErr := os.Stat(dest); statErr == nil {
			t.Errorf("untrusted %q created %s", repo, dest)
		}
	}
}

func TestResolveSourceWithUntrustedNeedsProxy(t *testing.T) {
	_, err := ResolveSourceWith("https://github.com/org/app.git", filepath.Join(t.TempDir(), "source"), CloneOptions{Untrusted: true})
	if err == nil || !strings.Contains(err.Error(), "guarded proxy") {
		t.Fatalf("untrusted clone without a proxy: err = %v, want a refusal", err)
	}
}

// proxyRecorder stands in for the guarded proxy: it records what git sends it
// and answers like an origin that wants credentials, so a git that would use
// stored credentials retries with them.
type proxyRecorder struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (p *proxyRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.reqs = append(p.reqs, r.Clone(r.Context()))
	p.mu.Unlock()
	w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
	http.Error(w, "auth required", http.StatusUnauthorized)
}

func (p *proxyRecorder) requests() []*http.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*http.Request(nil), p.reqs...)
}

// An untrusted clone must go through the given proxy and must not carry the
// host's git setup: a NO_PROXY that would bypass the proxy, gitconfig extra
// headers and credential helpers, git config injected through the
// environment, and ~/.netrc.
func TestResolveSourceWithUntrustedUsesProxyWithoutHostGitSetup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	rec := &proxyRecorder{}
	proxySrv := httptest.NewServer(rec)
	t.Cleanup(proxySrv.Close)

	const host = "git.example.test"
	opHome := t.TempDir()
	writeFile(t, filepath.Join(opHome, ".gitconfig"),
		"[http]\n\textraHeader = X-Operator-Secret: op-canary\n[credential]\n\thelper = store\n")
	writeFile(t, filepath.Join(opHome, ".git-credentials"), "http://op:op-canary-pass@"+host+"\n")
	writeFile(t, filepath.Join(opHome, ".netrc"), "machine "+host+" login op password netrc-canary\n")
	t.Setenv("HOME", opHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(opHome, ".config"))
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'http.extraheader=X-Env-Secret: env-canary'")

	dest := filepath.Join(t.TempDir(), "source")
	_, err := ResolveSourceWith("http://"+host+"/org/app.git", dest, CloneOptions{Untrusted: true, Proxy: proxySrv.URL})
	if err == nil {
		t.Fatal("clone against a 401 origin must fail")
	}

	reqs := rec.requests()
	if len(reqs) == 0 {
		t.Fatalf("git bypassed the proxy (NO_PROXY honored): %v", err)
	}
	for _, r := range reqs {
		if r.URL.Host != host || !strings.HasPrefix(r.URL.Path, "/org/app.git/") {
			t.Errorf("proxy saw %s %s, want a request for %s/org/app.git", r.Method, r.URL, host)
		}
		for _, h := range []string{"X-Operator-Secret", "X-Env-Secret", "Authorization"} {
			if v := r.Header.Get(h); v != "" {
				t.Errorf("untrusted clone sent the host's %s header: %q", h, v)
			}
		}
	}
}

// An untrusted clone works against a real smart-HTTP git server reached
// through the proxy, and checks symlinks out as plain files: the repository's
// content is the caller's, and a link to a path on this machine would let the
// source tools read the host's files.
func TestResolveSourceWithUntrustedClonesWithoutSymlinks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	execPath, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git exec path unavailable")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend not installed")
	}

	hostSecrets := t.TempDir()
	writeFile(t, filepath.Join(hostSecrets, "secret.txt"), "host-canary\n")
	work := filepath.Join(t.TempDir(), "work")
	writeFile(t, filepath.Join(work, "README.md"), "hello\n")
	if err := os.Symlink(hostSecrets, filepath.Join(work, "cfg")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	projects := t.TempDir()
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitRun(work, "init", "-q")
	gitRun(work, "add", "-A")
	gitRun(work, "commit", "-q", "-m", "init")
	gitRun(projects, "clone", "-q", "--bare", work, filepath.Join(projects, "app.git"))

	// git sends absolute-form requests to its proxy; answering them with
	// git-http-backend stands in for a guarded proxy in front of a git host.
	srv := httptest.NewServer(&cgi.Handler{
		Path: backend,
		Env:  []string{"GIT_PROJECT_ROOT=" + projects, "GIT_HTTP_EXPORT_ALL=1"},
	})
	t.Cleanup(srv.Close)

	root, err := ResolveSourceWith("http://git.example.test/app.git", filepath.Join(t.TempDir(), "source"),
		CloneOptions{Untrusted: true, Proxy: srv.URL})
	if err != nil {
		t.Fatalf("untrusted clone through the proxy failed: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "README.md")); err != nil || string(b) != "hello\n" {
		t.Fatalf("README.md = %q, %v; want the repository's file", b, err)
	}
	info, err := os.Lstat(filepath.Join(root, "cfg"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("untrusted clone checked out a symlink; it must be a plain file")
	}
	if _, err := os.Stat(filepath.Join(root, "cfg", "secret.txt")); err == nil {
		t.Fatal("a host file is readable through the clone")
	}
}

func TestIsolatedGitEnv(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"LANG=C.UTF-8",
		"HOME=/root",
		"XDG_CONFIG_HOME=/root/.config",
		"GIT_SSH_COMMAND=ssh -i /root/.ssh/id",
		"GIT_ASKPASS=/usr/bin/askpass",
		"GIT_CONFIG_COUNT=1",
		"GIT_SSL_NO_VERIFY=1",
		"GIT_SSL_CAINFO=/etc/ssl/corp.pem",
		"SSH_AUTH_SOCK=/tmp/agent.sock",
		"https_proxy=http://corp:3128",
		"HTTP_PROXY=http://corp:3128",
		"ALL_PROXY=socks5://corp:1080",
		"no_proxy=localhost,127.0.0.1",
		"NETRC=/root/.netrc",
		"GCM_CREDENTIAL_STORE=secretservice",
		"KRB5CCNAME=FILE:/tmp/krb5cc_0",
		"KRB5_CLIENT_KTNAME=FILE:/etc/krb5.client.keytab",
		"KRB5_KTNAME=FILE:/etc/krb5.keytab",
		"KRB5_CONFIG=/etc/krb5-corp.conf",
		"GSS_USE_PROXY=yes",
		"NTLM_USER_FILE=/root/.ntlm",
		"XALGORIX_API_TOKEN=operator-token",
		"XALGORIX_LLM=some/model",
		"SSL_CERT_FILE=/etc/ssl/certs/ca.pem",
	}
	env := map[string]string{}
	for _, kv := range isolatedGitEnv(base, "/tmp/isolated-home") {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := env[k]; dup {
			t.Errorf("%s set twice", k)
		}
		env[k] = v
	}
	want := map[string]string{
		"PATH":                "/usr/bin",
		"LANG":                "C.UTF-8",
		"HOME":                "/tmp/isolated-home",
		"XDG_CONFIG_HOME":     "/tmp/isolated-home",
		"GIT_CONFIG_NOSYSTEM": "1",
		"GIT_CONFIG_GLOBAL":   os.DevNull,
		"GIT_TERMINAL_PROMPT": "0",
		"GIT_ALLOW_PROTOCOL":  "http:https",
		"GIT_SSL_CAINFO":      "/etc/ssl/corp.pem",
		"SSL_CERT_FILE":       "/etc/ssl/certs/ca.pem",
		"KRB5CCNAME":          "FILE:" + filepath.Join("/tmp/isolated-home", "krb5cc-none"),
		"KRB5_CLIENT_KTNAME":  "FILE:" + filepath.Join("/tmp/isolated-home", "krb5-keytab-none"),
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("%s = %q, want %q", k, env[k], v)
		}
	}
	for _, k := range []string{"GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_CONFIG_COUNT", "GIT_SSL_NO_VERIFY",
		"SSH_AUTH_SOCK", "https_proxy", "HTTP_PROXY", "ALL_PROXY", "no_proxy", "NETRC", "GCM_CREDENTIAL_STORE",
		"KRB5_KTNAME", "KRB5_CONFIG", "GSS_USE_PROXY", "NTLM_USER_FILE",
		"XALGORIX_API_TOKEN", "XALGORIX_LLM"} {
		if _, ok := env[k]; ok {
			t.Errorf("%s must not reach an untrusted clone", k)
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
