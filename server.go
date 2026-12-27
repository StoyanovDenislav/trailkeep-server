package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Server authenticates phones and browsers, stores locations encrypted, and limits what each
// person sees to their own groups ("circle"). Admin accounts manage it but are never tracked.
type Server struct {
	store         *Store
	sealer        *Sealer
	events        *Events
	webDir        string
	secureCookies bool
	publicURL     string // base for invite links, e.g. https://trailkeep.example; empty: from the request
	skip2FA       bool   // local testing only (-insecure-skip-2fa)
	alerter       *Alerter
	attempts      attemptLimiter
	setup         setupState
	testSOS       testSOS
	sosStreams    sosStreams
	webAllow      []*net.IPNet // -web-allow: networks that may use the web app (empty: everyone)
}

const sessionCookie = "tk_session"

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pub", s.handlePub)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/me", s.withSession(s.handleMe))
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/setup/{token}", s.handleSetupCheck)
	mux.HandleFunc("POST /api/setup", s.handleSetup)
	mux.HandleFunc("GET /api/0/last", s.withSession(s.handleLast))
	mux.HandleFunc("GET /api/0/locations", s.withSession(s.handleLocations))
	mux.HandleFunc("GET /api/events", s.withSession(s.handleEvents))
	mux.HandleFunc("GET /api/sos/stream", s.withSession(s.handleSOSStream))
	mux.HandleFunc("POST /api/sos/test-ack", s.withSession(s.handleTestSOSAck))
	mux.HandleFunc("POST /api/invites", s.withSession(s.handleNewInvite))
	mux.HandleFunc("GET /api/invites/{code}", s.handleInviteInfo)
	mux.HandleFunc("POST /api/invites/{code}/accept", s.handleAcceptInvite)
	mux.HandleFunc("POST /api/invites/{code}/join", s.withSession(s.handleJoinInvite))
	mux.HandleFunc("GET /api/app-passwords", s.withWebSession(s.handleAppPasswords))
	mux.HandleFunc("POST /api/app-passwords", s.withWebSession(s.handleNewAppPassword))
	mux.HandleFunc("DELETE /api/app-passwords/{id}", s.withWebSession(s.handleDeleteAppPassword))
	mux.HandleFunc("GET /api/alerts", s.withWebSession(s.handleAlertTopic))
	mux.HandleFunc("GET /api/groups", s.withSession(s.handleMyGroups))
	mux.HandleFunc("POST /api/groups", s.withSession(s.handleCreateGroup))
	mux.HandleFunc("POST /api/groups/{id}/leave", s.withSession(s.handleLeaveGroup))
	s.adminRoutes(mux)
	// Unknown API paths: a clear 404, not the web app's catch-all (which would answer 405 to POSTs)
	// (one pattern per method: a method-less "/api/" would conflict with "GET /" in Go's router)
	unknownAPI := func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "This server doesn't know "+r.Method+" "+r.URL.Path+". Is it older than the app? Restart it after updating.", http.StatusNotFound)
	}
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		mux.HandleFunc(m+" /api/", unknownAPI)
	}
	if s.webDir != "" {
		mux.HandleFunc("GET /", s.handleWeb)
	}
	return securityHeaders(webGate(sameOrigin(mux, s.publicURL), s.webAllow))
}

// ---- phones ----

// validDevice: device names end up in topics (owntracks/<user>/<device>) and the key material binding.
func validDevice(d string) bool {
	if d == "" || len(d) > 32 {
		return false
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Server) handlePub(w http.ResponseWriter, r *http.Request) {
	username, password, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="Trailkeep"`)
		http.Error(w, "Sign in with your Trailkeep username and password.", http.StatusUnauthorized)
		return
	}
	user, err := s.store.CheckAppPassword(username, password)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="Trailkeep"`)
		http.Error(w, "Wrong username or app password. Set the phone up again from the web app (Set up a phone).", http.StatusUnauthorized)
		return
	}
	device := r.Header.Get("X-Limit-D")
	if device == "" {
		device = "phone"
	}
	if !validDevice(device) {
		http.Error(w, "Device names use letters, digits, - and _ (up to 32).", http.StatusBadRequest)
		return
	}
	if user.IsAdmin {
		http.Error(w, "Admin accounts manage the server and are not shared on the map. Use a personal account on phones.", http.StatusForbidden)
		return
	}
	if err := s.store.NoteDevice(user.AppPassword, device); err != nil {
		log.Printf("pub: note device %s/%s: %v", user.Username, device, err)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "Could not read the request.", http.StatusBadRequest)
		return
	}
	var msg map[string]any
	if err := json.Unmarshal(body, &msg); err != nil {
		http.Error(w, "The request is not valid JSON.", http.StatusBadRequest)
		return
	}
	if msg["_type"] == "location" {
		lat, latOK := msg["lat"].(float64)
		lon, lonOK := msg["lon"].(float64)
		tst, tstOK := msg["tst"].(float64)
		if !latOK || !lonOK || !tstOK || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
			http.Error(w, "A location needs lat, lon and tst.", http.StatusBadRequest)
			return
		}
		if err := s.store.AddLocation(s.sealer, user, device, int64(tst), body); err != nil {
			log.Printf("pub: store %s/%s: %v", user.Username, device, err)
			http.Error(w, "Could not save the location. Try again.", http.StatusInternalServerError)
			return
		}
		s.handleSOS(user, msg, device) // first, so a web refresh triggered below already sees the SOS
		s.events.Notify(user.Username)
	}
	// Other message types (cards, transitions, waypoints) are accepted and not stored yet.

	// Answer with everyone in the circle, so the app shows them without any friends list
	circle, err := s.store.Circle(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	last, err := s.store.LastLocations(s.sealer, circle)
	if err != nil {
		log.Printf("pub: last: %v", err)
		writeJSON(w, []any{}) // the location was saved; friends can wait for the next update
		return
	}
	out := friendsPayload(last, toSet(circle))
	s.markTestSOS(out, user.Username)
	w.Header().Set("X-Trailkeep-Circle", "full") // the app drops anyone not in this list; never on the error path above
	writeJSON(w, out)
}

// Fields a phone needs to draw a friend; anything else in a stored message stays private.
var friendFields = []string{"tid", "lat", "lon", "tst", "acc", "alt", "vel", "cog", "batt", "bs", "act", "inregions", "conn", "m", "sos", "sosReason"}

func friendsPayload(last []map[string]any, circle map[string]bool) []map[string]any {
	out := []map[string]any{}
	for _, loc := range last {
		u, _ := loc["username"].(string)
		if !circle[u] {
			continue
		}
		if loc["tid"] == nil { // apps need a tracker ID to draw a marker: fall back to initials
			loc["tid"] = strings.ToUpper(u[:min(2, len(u))])
		}
		topic := loc["topic"]
		if name, ok := loc["name"]; ok {
			card := map[string]any{"_type": "card", "name": name, "tid": loc["tid"], "topic": topic}
			if face, ok := loc["face"]; ok {
				card["face"] = face
			}
			out = append(out, card)
		}
		l := map[string]any{"_type": "location", "topic": topic}
		for _, k := range friendFields {
			if v, ok := loc[k]; ok {
				l[k] = v
			}
		}
		out = append(out, l)
	}
	return out
}

// ---- browsers ----

// handleLogin: password, then a 6-digit authenticator code. The first sign-in enrolls the
// authenticator. Answers 200 with the user, or 401 JSON {message, step} where step is
// "code" (ask for the code) or "enroll" (show secret/otpauthUrl as a QR, then ask for the code).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password, Code, NewPassword string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		loginError(w, http.StatusBadRequest, "Send a username and password.", nil)
		return
	}
	ip := clientIP(r)
	if s.attempts.blocked(ip, in.Username) {
		loginError(w, http.StatusTooManyRequests, "Too many tries. Wait 15 minutes, then try again.", nil)
		return
	}
	user, err := s.store.CheckPassword(in.Username, in.Password)
	if errors.Is(err, ErrBadLogin) {
		s.attempts.fail(ip, in.Username)
		time.Sleep(500 * time.Millisecond)
		loginError(w, http.StatusUnauthorized, "Wrong username or password.", nil)
		return
	}
	if err != nil {
		loginError(w, http.StatusInternalServerError, "Sign-in failed. Try again.", nil)
		return
	}
	// A password the admin set is for the first sign-in only (phones use their own app passwords)
	if user.MustChange {
		switch {
		case in.NewPassword == "":
			loginError(w, http.StatusUnauthorized, "Your admin set this password. Choose your own to continue.", map[string]any{"step": "change"})
			return
		case len(in.NewPassword) < 10:
			loginError(w, http.StatusBadRequest, "Use at least 10 characters.", map[string]any{"step": "change"})
			return
		case in.NewPassword == in.Password:
			loginError(w, http.StatusBadRequest, "Choose a password that's different from the one you were given.", map[string]any{"step": "change"})
			return
		}
		if err := s.store.SetPassword(user.Username, in.NewPassword); err != nil {
			loginError(w, http.StatusInternalServerError, "Could not save your new password. Try again.", map[string]any{"step": "change"})
			return
		}
		user.MustChange = false
	}
	if !s.skip2FA && !s.secondFactorOK(w, user, in.Code) {
		if in.Code != "" {
			s.attempts.fail(ip, in.Username) // a wrong code counts like a wrong password
		}
		return
	}
	token, err := s.store.NewSession(user.ID)
	if err != nil {
		loginError(w, http.StatusInternalServerError, "Sign-in failed. Try again.", nil)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: s.secureCookies, MaxAge: int(sessionMaxAge.Seconds()),
	})
	writeJSON(w, user)
}

// secondFactorOK checks (or enrolls) the authenticator code; on failure it has written the answer.
func (s *Server) secondFactorOK(w http.ResponseWriter, user *User, code string) bool {
	st, err := s.store.TOTP(s.sealer, user)
	if err != nil {
		loginError(w, http.StatusInternalServerError, "Sign-in failed. Try again.", nil)
		return false
	}
	now := time.Now()
	if st.Secret != "" {
		if code == "" {
			loginError(w, http.StatusUnauthorized, "Enter the 6-digit code from your authenticator app.", map[string]any{"step": "code"})
			return false
		}
		step, ok := verifyTOTP(st.Secret, code, now, st.LastStep)
		if !ok {
			time.Sleep(500 * time.Millisecond)
			loginError(w, http.StatusUnauthorized, "That code didn't work. Use the newest code, and check your phone's clock.", map[string]any{"step": "code"})
			return false
		}
		s.store.UseTOTPStep(user, step)
		return true
	}
	// Not enrolled yet: show a secret to scan, confirm it with a code
	if st.Pending != "" && code != "" {
		if step, ok := verifyTOTP(st.Pending, code, now, 0); ok {
			s.store.ConfirmTOTP(user, step)
			return true
		}
	}
	if st.Pending == "" {
		st.Pending = newTOTPSecret()
		if err := s.store.SetTOTPPending(s.sealer, user, st.Pending); err != nil {
			loginError(w, http.StatusInternalServerError, "Sign-in failed. Try again.", nil)
			return false
		}
	}
	msg := "Turn on two-step sign-in: scan this with an authenticator app, then enter the 6-digit code it shows."
	if code != "" {
		msg = "That code didn't work. Scan the code again if needed, use the newest code, and check your phone's clock."
	}
	loginError(w, http.StatusUnauthorized, msg, map[string]any{
		"step": "enroll", "secret": st.Pending, "otpauthUrl": otpauthURL(user.Username, st.Pending),
	})
	return false
}

func loginError(w http.ResponseWriter, status int, message string, extra map[string]any) {
	body := map[string]any{"message": message}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	w.WriteHeader(http.StatusNoContent)
}

type sessionHandler func(w http.ResponseWriter, r *http.Request, user *User)

// withSession accepts a browser session cookie, or the phone's username and password (Basic auth),
// so the apps can use the same endpoints (e.g. creating invites).
func (s *Server) withSession(h sessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if username, password, ok := r.BasicAuth(); ok {
			user, err := s.store.CheckAppPassword(username, password) // phones: app passwords only
			if err != nil {
				http.Error(w, "Wrong username or app password.", http.StatusUnauthorized)
				return
			}
			h(w, r, user)
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Error(w, "Sign in to see your people.", http.StatusUnauthorized)
			return
		}
		user, err := s.store.SessionUser(c.Value)
		if err != nil {
			http.Error(w, "Your sign-in has expired. Sign in again.", http.StatusUnauthorized)
			return
		}
		h(w, r, user)
	}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, user *User) {
	groups, err := s.store.Groups(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"username": user.Username, "name": user.DisplayName, "admin": user.IsAdmin, "groups": groups})
}

// ---- invites ----

func (s *Server) baseURL(r *http.Request) string {
	if s.publicURL != "" {
		return strings.TrimRight(s.publicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) handleNewInvite(w http.ResponseWriter, r *http.Request, user *User) {
	var in struct {
		GroupID int64 `json:"groupId"`
	}
	json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	if in.GroupID == 0 { // default: the inviter's first group
		groups, err := s.store.Groups(user.ID)
		if err != nil || len(groups) == 0 {
			http.Error(w, "You are not in a group yet, so there is nothing to invite people to.", http.StatusBadRequest)
			return
		}
		in.GroupID = groups[0].ID
	}
	code, expires, err := s.store.NewInvite(in.GroupID, user.ID)
	if errors.Is(err, ErrNotMember) {
		http.Error(w, "You can only invite people to groups you are in.", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "Could not create the invite. Try again.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"url": s.baseURL(r) + "/join/" + code, "expiresAt": expires.Unix()})
}

func (s *Server) handleInviteInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.store.Invite(r.PathValue("code"))
	if errors.Is(err, ErrInviteGone) {
		http.Error(w, "This invite has expired or was already used. Ask for a new one.", http.StatusGone)
		return
	}
	if err != nil {
		http.Error(w, "Could not check the invite.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, info)
}

func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Username, Password string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		http.Error(w, "Send your name, a username and a password.", http.StatusBadRequest)
		return
	}
	user, err := s.store.AcceptInvite(r.PathValue("code"), in.Username, in.Name, in.Password)
	switch {
	case errors.Is(err, ErrInviteGone):
		http.Error(w, "This invite has expired or was already used. Ask for a new one.", http.StatusGone)
		return
	case errors.Is(err, ErrBadName), errors.Is(err, ErrShortPass), errors.Is(err, ErrNameTaken), errors.Is(err, ErrBadDisplayName):
		msg := err.Error()
		http.Error(w, strings.ToUpper(msg[:1])+msg[1:]+".", http.StatusBadRequest)
		return
	case err != nil:
		http.Error(w, "Could not create your account. Try again.", http.StatusInternalServerError)
		return
	}
	// Next: sign in (which sets up two-step sign-in), then "Set up a phone" creates the app password
	writeJSON(w, map[string]any{"user": user})
}

// handleJoinInvite: someone who already has an account joins the group (scanned in the app, or signed in on the web).
func (s *Server) handleJoinInvite(w http.ResponseWriter, r *http.Request, user *User) {
	group, err := s.store.JoinWithInvite(r.PathValue("code"), user)
	switch {
	case errors.Is(err, ErrInviteGone):
		http.Error(w, "This invite has expired or was already used. Ask for a new one.", http.StatusGone)
		return
	case errors.Is(err, ErrAdminNotTracked):
		http.Error(w, "Admin accounts can't join groups. Use your personal account.", http.StatusForbidden)
		return
	case err != nil:
		http.Error(w, "Could not join the group. Try again.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, group)
}

// ---- phones: app passwords (managed from the browser only) ----

func (s *Server) withWebSession(h sessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			http.Error(w, "Manage phones from the web app.", http.StatusForbidden)
			return
		}
		s.withSession(h)(w, r)
	}
}

func (s *Server) handleAppPasswords(w http.ResponseWriter, r *http.Request, user *User) {
	list, err := s.store.AppPasswords(user.ID)
	if err != nil {
		http.Error(w, "Could not load your phones.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

// handleNewAppPassword: a random password for one phone, returned once inside ready-made app
// settings (the web app turns them into a QR code / setup link).
func (s *Server) handleNewAppPassword(w http.ResponseWriter, r *http.Request, user *User) {
	var in struct{ Label string }
	json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	id, password, err := s.store.NewAppPassword(user, in.Label)
	if errors.Is(err, ErrAdminNotTracked) {
		http.Error(w, "Admin accounts aren't tracked, so they have no phones.", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "Could not set up the phone. Try again.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"id": id,
		"config": map[string]any{
			"_type": "configuration", "mode": 3, "url": s.baseURL(r) + "/pub", "auth": true,
			"username": user.Username, "password": password, "deviceId": deviceIDFor(in.Label, id), "tid": initialsOf(user.DisplayName),
		},
	})
}

func (s *Server) handleDeleteAppPassword(w http.ResponseWriter, r *http.Request, user *User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || s.store.DeleteAppPassword(user.ID, id) != nil {
		http.Error(w, "No such phone.", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deviceIDFor: each phone its own device name (two phones on one account must not overwrite each
// other): the label as a slug ("Mila's Pixel" → "mila-s-pixel"), or phone-<id> for unnamed ones.
func deviceIDFor(label string, id int64) string {
	var b strings.Builder
	for _, c := range strings.ToLower(label) {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			b.WriteRune(c)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 24 {
		slug = strings.Trim(slug[:24], "-")
	}
	if slug == "" || slug == "phone" {
		return fmt.Sprintf("phone-%d", id)
	}
	return slug
}

func initialsOf(name string) string {
	out := ""
	for _, w := range strings.Fields(name) {
		out += strings.ToUpper(string([]rune(w)[0]))
		if len([]rune(out)) == 2 {
			break
		}
	}
	return out
}

// ---- groups, member side (phones use Basic auth, browsers the session) ----

func (s *Server) handleMyGroups(w http.ResponseWriter, r *http.Request, user *User) {
	groups, err := s.store.MyGroups(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, groups)
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request, user *User) {
	if user.IsAdmin {
		http.Error(w, "Admin accounts aren't members of groups. Use the admin panel to create one.", http.StatusForbidden)
		return
	}
	var in struct{ Name string }
	if !decode(w, r, &in) {
		return
	}
	g, err := s.store.CreateOwnGroup(user.ID, in.Name)
	if err != nil {
		http.Error(w, sentence(err), http.StatusBadRequest)
		return
	}
	writeJSON(w, g)
}

func (s *Server) handleLeaveGroup(w http.ResponseWriter, r *http.Request, user *User) {
	id, ok := groupID(w, r)
	if !ok {
		return
	}
	if err := s.store.LeaveGroup(user.ID, id); err != nil {
		http.Error(w, "You are not in that group.", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
