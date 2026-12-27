package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// ---- response headers ----

// contentSecurityPolicy: the web app only loads its own files plus OpenStreetMap tiles. A script
// injected into a page (an XSS) can't load or send anything elsewhere, nor run inline.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: https://tile.openstreetmap.org; font-src 'self' data:; connect-src 'self'; " +
	"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin") // OSM tiles need the origin as Referer
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		next.ServeHTTP(w, r)
	})
}

// ---- cross-site requests ----

// sameOrigin refuses state-changing browser requests sent from another site (a CSRF backstop on
// top of SameSite cookies). Phones send no Origin header, so they are unaffected.
// The request's own Host, a proxy's X-Forwarded-Host and the configured public address all count as
// this site, so a reverse proxy that rewrites Host doesn't lock people out.
func sameOrigin(next http.Handler, publicURL string) http.Handler {
	public := ""
	if u, err := url.Parse(publicURL); err == nil {
		public = u.Host
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				ok := err == nil && u.Host != "" && (strings.EqualFold(u.Host, r.Host) ||
					strings.EqualFold(u.Host, r.Header.Get("X-Forwarded-Host")) || (public != "" && strings.EqualFold(u.Host, public)))
				if !ok {
					http.Error(w, "Requests from other websites are not allowed.", http.StatusForbidden)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- sign-in attempts ----

// attemptLimiter counts failed sign-ins (wrong password or code) per client address and per
// username, and refuses further tries for a while once a limit is hit. In memory: resets on restart.
type attemptLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

const (
	attemptWindow     = 15 * time.Minute
	maxFailuresPerIP  = 10
	maxFailuresPerUse = 20 // higher than per address, so one attacker can't easily lock someone out
)

func (l *attemptLimiter) recent(key string, now time.Time) []time.Time {
	kept := l.failures[key][:0]
	for _, t := range l.failures[key] {
		if now.Sub(t) < attemptWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, key)
	} else {
		l.failures[key] = kept
	}
	return kept
}

// blocked reports whether this address or username has used up its tries.
func (l *attemptLimiter) blocked(ip, username string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil {
		return false
	}
	now := time.Now()
	return len(l.recent("ip:"+ip, now)) >= maxFailuresPerIP ||
		len(l.recent("user:"+strings.ToLower(username), now)) >= maxFailuresPerUse
}

func (l *attemptLimiter) fail(ip, username string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil {
		l.failures = map[string][]time.Time{}
	}
	now := time.Now()
	for _, k := range []string{"ip:" + ip, "user:" + strings.ToLower(username)} {
		l.failures[k] = append(l.recent(k, now), now)
	}
}

// clientIP: the connecting address, or the first X-Forwarded-For entry when the connection comes
// from this machine (a reverse proxy such as Caddy or nginx on the same host).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || trustForwarded) {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			// The last entry is the one our proxy added; earlier ones come from the client and can be faked
			parts := strings.Split(fwd, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return host
}

// ---- web allow-list ----

// parseNets reads "192.168.0.0/24, 10.8.0.5" (networks or single addresses) for -web-allow.
func parseNets(list string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			ip := net.ParseIP(item)
			if ip == nil {
				return nil, fmt.Errorf("%q is not an IP address or network", item)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			item = fmt.Sprintf("%s/%d", item, bits)
		}
		_, n, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or network", item)
		}
		nets = append(nets, n)
	}
	return nets, nil
}

// phoneRequest: what the apps call. Phones move between networks, so these stay reachable from
// anywhere; each one checks the phone's app password itself. Basic auth only counts on the
// phone routes, so adding the header doesn't open the web app or its sign-in.
func phoneRequest(r *http.Request) bool {
	p := r.URL.Path
	if p == "/pub" || p == "/healthz" {
		return true
	}
	if _, _, ok := r.BasicAuth(); !ok {
		return false
	}
	switch {
	case r.Method == "GET" && p == "/api/sos/stream",
		r.Method == "POST" && p == "/api/sos/test-ack",
		p == "/api/groups",
		r.Method == "POST" && p == "/api/invites",
		r.Method == "POST" && strings.HasPrefix(p, "/api/groups/") && strings.HasSuffix(p, "/leave"),
		r.Method == "POST" && strings.HasPrefix(p, "/api/invites/") && strings.HasSuffix(p, "/join"):
		return true
	}
	return false
}

// webGate: with -web-allow, the web app and its API answer only to those networks.
func webGate(next http.Handler, allow []*net.IPNet) http.Handler {
	if len(allow) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !phoneRequest(r) {
			ip := net.ParseIP(clientIP(r))
			ok := false
			for _, n := range allow {
				if ip != nil && n.Contains(ip) {
					ok = true
					break
				}
			}
			if !ok {
				http.Error(w, "Trailkeep's web app isn't available from this network.", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// trustForwarded: -behind-proxy, for a reverse proxy in another container (not on loopback)
var trustForwarded bool

// ---- names ----

const maxNameLen = 60

// cleanName trims a display or group name and rejects empty, overlong or control-character names
// (line breaks would also break the ntfy alert headers the name goes into).
func cleanName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > maxNameLen || !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}
