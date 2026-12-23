package main

import (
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
			return strings.TrimSpace(strings.Split(fwd, ",")[0])
		}
	}
	return host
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
