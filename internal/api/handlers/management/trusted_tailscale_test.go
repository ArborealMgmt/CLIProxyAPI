package management

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// runTrusted sends a request through the middleware with peerUID recorded as the
// trusted-socket peer (-1 = request did not arrive on the trusted socket).
func runTrusted(t *testing.T, peerUID int, headers map[string]string) int {
	t.Helper()
	h := &Handler{
		cfg:            &config.Config{},
		failedAttempts: make(map[string]*attemptInfo),
		envSecret:      "test-secret",
	}
	engine := gin.New()
	if err := engine.SetTrustedProxies(nil); err != nil {
		t.Fatal(err)
	}
	engine.GET("/v8/management/config", h.Middleware(), func(c *gin.Context) { c.Status(http.StatusOK) })
	req := httptest.NewRequest(http.MethodGet, "/v8/management/config", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Host = "cliproxy.example.ts.net"
	if peerUID >= 0 {
		req = req.WithContext(context.WithValue(req.Context(), trustedPeerKey{}, peerUID))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec.Code
}

func TestTrustedTailscaleLogin(t *testing.T) {
	login := func(extra map[string]string) map[string]string {
		out := map[string]string{"Tailscale-User-Login": "Ben@github"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name    string
		socket  string
		logins  string
		peer    int
		headers map[string]string
		want    int
	}{
		{"feature off", "", "*", 0, login(nil), http.StatusUnauthorized},
		{"listed login via tailscaled", "/s", "ben@github,x@github", 0, login(nil), http.StatusOK},
		{"wildcard admits any user login", "/s", "*", 0, map[string]string{"Tailscale-User-Login": "someone@github"}, http.StatusOK},
		{"same-origin browser", "/s", "*", 0, login(map[string]string{"Origin": "https://cliproxy.example.ts.net", "Sec-Fetch-Site": "same-origin"}), http.StatusOK},
		{"unlisted login", "/s", "ben@github", 0, map[string]string{"Tailscale-User-Login": "someone@github"}, http.StatusUnauthorized},
		{"tagged device has no login", "/s", "*", 0, nil, http.StatusUnauthorized},
		{"non-root peer on socket", "/s", "*", 1000, login(nil), http.StatusUnauthorized},
		{"not on trusted socket (e.g. :8317 TCP forward)", "/s", "*", -1, login(nil), http.StatusUnauthorized},
		{"cross-site origin", "/s", "*", 0, login(map[string]string{"Origin": "http://evil.example"}), http.StatusUnauthorized},
		{"cross-site fetch metadata", "/s", "*", 0, login(map[string]string{"Sec-Fetch-Site": "cross-site"}), http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(TrustedSocketEnv, tc.socket)
			t.Setenv(TrustedTailscaleLoginsEnv, tc.logins)
			if got := runTrusted(t, tc.peer, tc.headers); got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestTrustedSocketRecordsKernelPeerUID checks SO_PEERCRED end to end on a real socket.
func TestTrustedSocketRecordsKernelPeerUID(t *testing.T) {
	dir, err := os.MkdirTemp("", "cpa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "m.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	tl := TrustedSocketListener{Listener: l}
	defer func() { _ = tl.Close() }()

	type result struct {
		ctx context.Context
		err error
	}
	got := make(chan result, 1)
	go func() {
		c, errAccept := tl.Accept()
		if errAccept != nil {
			got <- result{err: errAccept}
			return
		}
		defer func() { _ = c.Close() }()
		got <- result{ctx: ConnContext(context.Background(), c)}
	}()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	uid, ok := r.ctx.Value(trustedPeerKey{}).(int)
	if !ok {
		t.Skip("SO_PEERCRED unavailable on this platform")
	}
	if uid != os.Getuid() {
		t.Fatalf("peer uid = %d, want %d", uid, os.Getuid())
	}
	// A plain TCP connection is never marked.
	if ConnContext(context.Background(), &net.TCPConn{}).Value(trustedPeerKey{}) != nil {
		t.Fatal("TCP connection marked as trusted peer")
	}
}

func TestInjectTrustedPanelBootstrap(t *testing.T) {
	out := string(InjectTrustedPanelBootstrap([]byte("<!doctype html><HEAD><title>x</title></HEAD>")))
	if !strings.HasPrefix(out, "<!doctype html><HEAD>"+TrustedPanelBootstrap+"<title>") {
		t.Fatalf("bootstrap not injected after <head>: %s", out)
	}
	out = string(InjectTrustedPanelBootstrap([]byte("<p>no head</p>")))
	if !strings.HasPrefix(out, TrustedPanelBootstrap) {
		t.Fatalf("bootstrap not prepended: %s", out)
	}
}
