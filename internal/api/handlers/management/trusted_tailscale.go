package management

// Arboreal fork: password-free management for Tailscale users.
//
// CPA_MANAGEMENT_TRUSTED_SOCKET (an absolute path, e.g.
// /home/ben/.cli-proxy-api/run/management.sock) makes the server listen on a
// Unix socket as well. Put it in a directory only the service user can enter
// (0700): then only that user and root can connect. On cena,
// `tailscale serve --https=8318 unix:<socket>` and the svc:cliproxy Tailscale
// Service point at it; tailscaled's HTTP proxy replaces any client-sent
// Tailscale-User-* headers with the caller's verified identity.
//
// A request skips the management key only when all of these hold:
//
//   - it arrived on the trusted socket and the kernel reports (SO_PEERCRED)
//     that the connecting process runs as root, i.e. tailscaled;
//   - CPA_MANAGEMENT_TRUSTED_TAILSCALE_LOGINS lists the caller's
//     Tailscale-User-Login, or is "*" for any user login (tagged devices carry
//     no login and never match);
//   - a browser Origin / Sec-Fetch-Site, when present, is same-origin.
//
// Everything on the TCP listener (including the :8317 tailscale serve TCP
// forward, which passes client headers through untouched) never qualifies.

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// TrustedSocketEnv is the Unix socket whose root-owned peers may vouch for Tailscale identity.
const TrustedSocketEnv = "CPA_MANAGEMENT_TRUSTED_SOCKET"

// TrustedTailscaleLoginsEnv lists Tailscale logins that may use management without a key.
const TrustedTailscaleLoginsEnv = "CPA_MANAGEMENT_TRUSTED_TAILSCALE_LOGINS"

// trustedPeerUID is the only peer allowed to vouch for identity (tailscaled runs as root).
const trustedPeerUID = 0

// TrustedSocketPath returns the configured trusted socket path, if any.
func TrustedSocketPath() string { return strings.TrimSpace(os.Getenv(TrustedSocketEnv)) }

type trustedPeerKey struct{}

// PeerConn marks a connection accepted on the trusted socket with its kernel-reported peer uid.
type PeerConn struct {
	net.Conn
	UID   int
	UIDOK bool
}

// TrustedSocketListener wraps a Unix listener and records each peer's uid via SO_PEERCRED.
type TrustedSocketListener struct{ net.Listener }

// Accept returns connections wrapped as *PeerConn.
func (l TrustedSocketListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc := &PeerConn{Conn: c}
	if uc, ok := c.(*net.UnixConn); ok {
		pc.UID, pc.UIDOK = peerUID(uc)
	}
	return pc, nil
}

// ConnContext marks requests on trusted-socket connections; use as http.Server.ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if pc, ok := c.(*PeerConn); ok && pc.UIDOK {
		return context.WithValue(ctx, trustedPeerKey{}, pc.UID)
	}
	return ctx
}

func trustedLogins() map[string]struct{} {
	out := map[string]struct{}{}
	for _, login := range strings.Split(os.Getenv(TrustedTailscaleLoginsEnv), ",") {
		if login = strings.ToLower(strings.TrimSpace(login)); login != "" {
			out[login] = struct{}{}
		}
	}
	return out
}

func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	for _, host := range []string{r.Host, r.Header.Get("X-Forwarded-Host")} {
		if host != "" && strings.EqualFold(u.Host, host) {
			return true
		}
	}
	return false
}

// IsTrustedManagementRequest reports whether r may use management without a key.
func IsTrustedManagementRequest(r *http.Request) bool {
	if r == nil || TrustedSocketPath() == "" {
		return false
	}
	uid, ok := r.Context().Value(trustedPeerKey{}).(int)
	if !ok || uid != trustedPeerUID {
		return false
	}
	logins := trustedLogins()
	if len(logins) == 0 {
		return false
	}
	login := strings.ToLower(strings.TrimSpace(r.Header.Get("Tailscale-User-Login")))
	if login == "" {
		return false
	}
	if _, everyone := logins["*"]; !everyone {
		if _, listed := logins[login]; !listed {
			return false
		}
	}
	return sameOrigin(r)
}

// TrustedPanelBootstrap is injected into management.html for trusted requests.
// It stores a placeholder session in the panel's own storage format
// (cli-proxy-auth, enc::v2 XOR obfuscation) so the panel logs in on its own.
// The server ignores the placeholder key for trusted requests. If the panel's
// storage format changes, the login form shows and any value is accepted.
const TrustedPanelBootstrap = `<script>/* arboreal: tailnet-trusted management */(function(){try{var ls=window.localStorage,K="cli-proxy-auth";if(ls.getItem("isLoggedIn")==="true"&&ls.getItem(K))return;var enc=new TextEncoder(),key=enc.encode("cli-proxy-api-webui::secure-storage|"+location.host),data=enc.encode(JSON.stringify({state:{apiBase:location.origin,managementKey:"tailnet-trusted",rememberPassword:true},version:0})),out="";for(var i=0;i<data.length;i++)out+=String.fromCharCode(data[i]^key[i%key.length]);ls.setItem(K,"enc::v2::"+btoa(out));ls.setItem("isLoggedIn","true");}catch(e){}})();</script>`

// InjectTrustedPanelBootstrap inserts TrustedPanelBootstrap right after <head>.
func InjectTrustedPanelBootstrap(html []byte) []byte {
	s := string(html)
	idx := strings.Index(strings.ToLower(s), "<head>")
	if idx < 0 {
		return []byte(TrustedPanelBootstrap + s)
	}
	idx += len("<head>")
	return []byte(s[:idx] + TrustedPanelBootstrap + s[idx:])
}
