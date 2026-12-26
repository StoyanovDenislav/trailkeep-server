package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setup(t *testing.T) (*httptest.Server, *Store) {
	t.Helper()
	sealer, err := NewSealer(make([]byte, 32))
	must(t, err)
	store, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), sealer)
	if err != nil {
		t.Fatal(err)
	}
	users := map[string]*User{}
	for _, u := range []string{"alice", "bob", "carol"} {
		users[u], err = store.AddUser(u, strings.ToUpper(u[:1])+u[1:], u+"-password", false)
		must(t, err)
		// tests post as phones with the same string as app password, to keep them readable
		_, err = store.AddAppPassword(users[u], "Phone", u+"-password")
		must(t, err)
	}
	_, err = store.AddWeakUser("admin", "Admin", "admin", true)
	must(t, err)
	must(t, store.AddGroup("family"))
	must(t, store.Join("family", "alice"))
	must(t, store.Join("family", "bob"))
	must(t, store.AddLocation(sealer, users["bob"], "phone", 100, []byte(`{"_type":"location","tid":"BO","lat":2,"lon":2,"tst":100,"act":"vehicle","vel":50}`)))
	must(t, store.AddLocation(sealer, users["carol"], "phone", 100, []byte(`{"_type":"location","tid":"CA","lat":3,"lon":3,"tst":100}`)))

	s := &Server{store: store, sealer: sealer, events: NewEvents(), skip2FA: true} // 2FA has its own test
	srv := httptest.NewServer(s.Routes())
	t.Cleanup(srv.Close)
	return srv, store
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func pub(t *testing.T, base, user, pass, claimedUser string) (*http.Response, []map[string]any) {
	req, _ := http.NewRequest("POST", base+"/pub", strings.NewReader(`{"_type":"location","lat":1,"lon":1,"tst":1}`))
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	req.Header.Set("X-Limit-U", claimedUser)
	req.Header.Set("X-Limit-D", "phone")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestPubNeedsAValidLogin(t *testing.T) {
	srv, store := setup(t)
	if r, _ := pub(t, srv.URL, "", "", ""); r.StatusCode != 401 {
		t.Fatalf("no login: got %d", r.StatusCode)
	}
	if r, _ := pub(t, srv.URL, "alice", "wrong-password", ""); r.StatusCode != 401 {
		t.Fatalf("wrong password: got %d", r.StatusCode)
	}
	if r, _ := pub(t, srv.URL, "nobody", "whatever-password", ""); r.StatusCode != 401 {
		t.Fatalf("unknown user: got %d", r.StatusCode)
	}
	if last, _ := store.LastLocations(nil, []string{"alice"}); len(last) != 0 {
		t.Fatalf("rejected requests were stored: %v", last)
	}
}

func TestPubUsesTheAccountNotTheClaimedUser(t *testing.T) {
	srv, store := setup(t)
	r, _ := pub(t, srv.URL, "alice", "alice-password", "carol")
	if r.StatusCode != 200 {
		t.Fatalf("got %d", r.StatusCode)
	}
	srvLast := func(user string) []map[string]any {
		c := login(t, srv.URL, "alice", "alice-password")
		r := get(t, srv.URL+"/api/0/last", c)
		defer r.Body.Close()
		var all []map[string]any
		json.NewDecoder(r.Body).Decode(&all)
		var out []map[string]any
		for _, l := range all {
			if l["username"] == user {
				out = append(out, l)
			}
		}
		return out
	}
	if l := srvLast("alice"); len(l) != 1 || l[0]["tst"].(float64) != 1 {
		t.Fatalf("alice's own location not stored under alice: %v", l)
	}
	carol, err := store.LastLocations(testSealer(t), []string{"carol"})
	if err != nil || len(carol) != 1 || carol[0]["tst"].(float64) != 100 {
		t.Fatalf("claiming to be carol changed carol's location: %v %v", carol, err)
	}
}

func TestPubAnswersWithTheCircleOnly(t *testing.T) {
	srv, _ := setup(t)
	_, out := pub(t, srv.URL, "alice", "alice-password", "")
	topics := map[string]bool{}
	for _, m := range out {
		topics[m["_type"].(string)+" "+m["topic"].(string)] = true
		if _, leaked := m["ghash"]; leaked {
			t.Fatalf("field outside the friend whitelist sent to phone: %v", m)
		}
	}
	for _, want := range []string{"location owntracks/alice/phone", "card owntracks/alice/phone", "location owntracks/bob/phone", "card owntracks/bob/phone"} {
		if !topics[want] {
			t.Errorf("missing %q in %v", want, topics)
		}
	}
	if topics["location owntracks/carol/phone"] {
		t.Error("carol is not in alice's groups but was sent")
	}
}

func login(t *testing.T, base, user, pass string) *http.Cookie {
	resp, err := http.Post(base+"/api/login", "application/json", strings.NewReader(`{"username":"`+user+`","password":"`+pass+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatalf("no session cookie (status %d)", resp.StatusCode)
	return nil
}

func get(t *testing.T, url string, c *http.Cookie) *http.Response {
	req, _ := http.NewRequest("GET", url, nil)
	if c != nil {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestWebSeesOnlyTheCircle(t *testing.T) {
	srv, _ := setup(t)
	if r := get(t, srv.URL+"/api/0/last", nil); r.StatusCode != 401 {
		t.Fatalf("no session: got %d", r.StatusCode)
	}
	c := login(t, srv.URL, "alice", "alice-password")
	r := get(t, srv.URL+"/api/0/last", c)
	var last []map[string]any
	json.NewDecoder(r.Body).Decode(&last)
	r.Body.Close()
	if len(last) != 1 || last[0]["username"] != "bob" { // alice hasn't posted yet; carol isn't in her group
		t.Fatalf("alice should see only bob, got %v", last)
	}
	if r := get(t, srv.URL+"/api/0/locations?user=carol&device=phone&from=1970-01-01T00:00:00&to=2100-01-01T00:00:00", c); r.StatusCode != 403 {
		t.Fatalf("carol's history: got %d, want 403", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/0/locations?user=bob&device=phone&from=1970-01-01T00:00:00&to=2100-01-01T00:00:00", c); r.StatusCode != 200 {
		t.Fatalf("bob's history: got %d, want 200", r.StatusCode)
	}
}

func TestUsernameRules(t *testing.T) {
	store, _ := OpenStore(filepath.Join(t.TempDir(), "t.db"), testSealer(t))
	for _, bad := range []string{"a", "has space", "../etc", "UPPER/x", strings.Repeat("x", 33)} {
		if _, err := store.AddUser(bad, "", "long-enough-pass", false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := store.AddUser("ok-name", "", "short", false); err != ErrShortPass {
		t.Errorf("short password: %v", err)
	}
}

func TestSessionsAreStoredHashed(t *testing.T) {
	store, _ := OpenStore(filepath.Join(t.TempDir(), "t.db"), testSealer(t))
	u, err := store.AddUser("dana", "", "dana-password", false)
	must(t, err)
	token, err := store.NewSession(u.ID)
	must(t, err)
	var n int
	store.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE token_hash = ?`, token).Scan(&n)
	if n != 0 {
		t.Fatal("raw session token found in the database")
	}
	if got, err := store.SessionUser(token); err != nil || got.Username != "dana" {
		t.Fatalf("session lookup: %v %v", got, err)
	}
	must(t, store.DeleteSession(token))
	if _, err := store.SessionUser(token); err == nil {
		t.Fatal("session still valid after sign-out")
	}
}

func TestWeakPasswordsOnlyWhenAllowed(t *testing.T) {
	store, _ := OpenStore(filepath.Join(t.TempDir(), "t.db"), testSealer(t))
	if _, err := store.AddUser("test", "", "test", false); err != ErrShortPass {
		t.Fatalf("normal add accepted a weak password: %v", err)
	}
	if _, err := store.AddWeakUser("test", "", "test", false); err != nil {
		t.Fatalf("weak add: %v", err)
	}
	if _, err := store.AddWeakUser("empty", "", "", false); err != ErrShortPass {
		t.Fatalf("empty password accepted: %v", err)
	}
	if _, err := store.CheckPassword("test", "test"); err != nil {
		t.Fatalf("test/test sign-in: %v", err)
	}
}

func TestInviteFlow(t *testing.T) {
	srv, _ := setup(t)
	c := login(t, srv.URL, "alice", "alice-password")

	req, _ := http.NewRequest("POST", srv.URL+"/api/invites", strings.NewReader(`{}`))
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	var inv struct {
		URL string `json:"url"`
	}
	json.NewDecoder(resp.Body).Decode(&inv)
	resp.Body.Close()
	code := inv.URL[strings.LastIndex(inv.URL, "/")+1:]
	if !strings.Contains(inv.URL, "/join/") || len(code) != 32 {
		t.Fatalf("bad invite url %q", inv.URL)
	}

	if r := get(t, srv.URL+"/api/invites/"+code, nil); r.StatusCode != 200 {
		t.Fatalf("invite info: %d", r.StatusCode)
	}
	accept := func(username string) *http.Response {
		r, err := http.Post(srv.URL+"/api/invites/"+code+"/accept", "application/json",
			strings.NewReader(`{"name":"Dan","username":"`+username+`","password":"dan-password"}`))
		must(t, err)
		return r
	}
	if r := accept("alice"); r.StatusCode != 400 {
		t.Fatalf("taken username: got %d", r.StatusCode)
	}
	r := accept("dan")
	if r.StatusCode != 200 {
		t.Fatalf("accept: got %d", r.StatusCode)
	}
	for _, c := range r.Cookies() {
		if c.Name == sessionCookie {
			t.Fatal("joining must not sign in: two-step sign-in comes first")
		}
	}
	r.Body.Close()
	if r := accept("dan2"); r.StatusCode != 410 {
		t.Fatalf("second use of the same invite: got %d, want 410", r.StatusCode)
	}

	// dan is in alice's group: he sees alice, alice sees him
	dc := login(t, srv.URL, "dan", "dan-password")
	me := get(t, srv.URL+"/api/me", dc)
	var m struct {
		Groups []Group `json:"groups"`
	}
	json.NewDecoder(me.Body).Decode(&m)
	if len(m.Groups) != 1 || m.Groups[0].Name != "family" {
		t.Fatalf("dan's groups: %v", m.Groups)
	}
}

func TestCannotInviteToOthersGroups(t *testing.T) {
	srv, _ := setup(t)
	c := login(t, srv.URL, "carol", "carol-password") // carol is in no group
	req, _ := http.NewRequest("POST", srv.URL+"/api/invites", strings.NewReader(`{"groupId":1}`))
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	if resp.StatusCode != 403 {
		t.Fatalf("got %d, want 403", resp.StatusCode)
	}
}

func TestPhonesCanInviteWithTheirLogin(t *testing.T) {
	srv, _ := setup(t)
	invite := func(user, pass string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/api/invites", strings.NewReader(`{}`))
		req.SetBasicAuth(user, pass)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := invite("alice", "alice-password"); got != 200 {
		t.Fatalf("phone invite: got %d", got)
	}
	if got := invite("alice", "wrong-password"); got != 401 {
		t.Fatalf("wrong password: got %d", got)
	}
}

func TestLocationsAreEncryptedAtRest(t *testing.T) {
	srv, store := setup(t)
	pub(t, srv.URL, "alice", "alice-password", "")
	rows, err := store.db.Query(`SELECT data FROM locations`)
	must(t, err)
	defer rows.Close()
	n := 0
	for rows.Next() {
		var blob []byte
		rows.Scan(&blob)
		if strings.Contains(string(blob), "lat") || strings.Contains(string(blob), "location") {
			t.Fatalf("plaintext found in stored location: %q", blob)
		}
		n++
	}
	if n < 3 {
		t.Fatalf("expected the stored locations, got %d", n)
	}
	// a different key can't read them
	other, _ := NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	if _, err := store.LastLocations(other, []string{"bob"}); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
}

func TestAdminIsManagementOnly(t *testing.T) {
	srv, store := setup(t)
	if r, _ := pub(t, srv.URL, "admin", "admin", ""); r.StatusCode != 401 { // admins have no app passwords
		t.Fatalf("admin posting a location: got %d, want 401", r.StatusCode)
	}
	if err := store.Join("family", "admin"); err != ErrAdminNotTracked {
		t.Fatalf("admin joined a group: %v", err)
	}
	ac := login(t, srv.URL, "admin", "admin")
	r := get(t, srv.URL+"/api/admin/users", ac)
	if r.StatusCode != 200 {
		t.Fatalf("admin user list: %d", r.StatusCode)
	}
	r.Body.Close()
	mc := login(t, srv.URL, "alice", "alice-password")
	if r := get(t, srv.URL+"/api/admin/users", mc); r.StatusCode != 403 {
		t.Fatalf("member reached the admin API: %d", r.StatusCode)
	}
	// admin creates a person and adds them to a group; they then see the group
	post := func(path, body string) int {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.AddCookie(ac)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post("/api/admin/users", `{"username":"eve","name":"Eve","password":"eve-password"}`); c != 200 {
		t.Fatalf("create user: %d", c)
	}
	if c := post("/api/admin/groups/1/members", `{"username":"eve"}`); c != 204 {
		t.Fatalf("add member: %d", c)
	}
	if c := post("/api/admin/groups/1/members", `{"username":"admin"}`); c != 400 {
		t.Fatalf("adding the admin to a group: %d, want 400", c)
	}
	if c := post("/api/admin/groups/1/invites", `{}`); c != 200 {
		t.Fatalf("admin invite: %d", c)
	}
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/admin/users/admin", nil)
	req.AddCookie(ac)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 400 {
		t.Fatalf("admin deleted itself: %d", resp.StatusCode)
	}
}

func TestMembersManageTheirOwnGroups(t *testing.T) {
	srv, _ := setup(t)
	do := func(method, path, body, user, pass string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.SetBasicAuth(user, pass) // as a phone would
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		return resp
	}
	// alice starts "Climbing" and is its only member; she now has two groups
	r := do("POST", "/api/groups", `{"name":"Climbing"}`, "alice", "alice-password")
	var g Group
	json.NewDecoder(r.Body).Decode(&g)
	r.Body.Close()
	if r.StatusCode != 200 || g.ID == 0 {
		t.Fatalf("create group: %d %v", r.StatusCode, g)
	}
	r = do("GET", "/api/groups", "", "alice", "alice-password")
	var mine []GroupWithMembers
	json.NewDecoder(r.Body).Decode(&mine)
	r.Body.Close()
	if len(mine) != 2 {
		t.Fatalf("alice's groups: %v", mine)
	}
	for _, gr := range mine {
		for _, m := range gr.Members {
			if m.Username == "admin" || m.Username == "carol" {
				t.Fatalf("%s should not be listed in %s", m.Username, gr.Name)
			}
		}
	}
	// leaving the last member deletes the group
	if r := do("POST", fmt.Sprintf("/api/groups/%d/leave", g.ID), "", "alice", "alice-password"); r.StatusCode != 204 {
		t.Fatalf("leave: %d", r.StatusCode)
	}
	if r := do("POST", fmt.Sprintf("/api/groups/%d/leave", g.ID), "", "alice", "alice-password"); r.StatusCode != 404 {
		t.Fatalf("leave twice: %d", r.StatusCode)
	}
	if r := do("POST", "/api/groups", `{"name":"Nope"}`, "admin", "admin"); r.StatusCode != 401 { // admins have no app passwords
		t.Fatalf("admin creating a member group: %d", r.StatusCode)
	}
}

func TestTwoStepSignIn(t *testing.T) {
	store, _ := OpenStore(filepath.Join(t.TempDir(), "t.db"), testSealer(t))
	sealer, _ := NewSealer(make([]byte, 32))
	_, err := store.AddUser("dana", "Dana", "dana-password", false)
	must(t, err)
	srv := httptest.NewServer((&Server{store: store, sealer: sealer, events: NewEvents()}).Routes())
	defer srv.Close()
	try := func(code string) (int, map[string]any, bool) {
		resp, err := http.Post(srv.URL+"/api/login", "application/json",
			strings.NewReader(`{"username":"dana","password":"dana-password","code":"`+code+`"}`))
		must(t, err)
		defer resp.Body.Close()
		var body map[string]any
		json.NewDecoder(resp.Body).Decode(&body)
		signedIn := false
		for _, c := range resp.Cookies() {
			signedIn = signedIn || c.Name == sessionCookie
		}
		return resp.StatusCode, body, signedIn
	}
	// first sign-in: enroll
	status, body, in := try("")
	if status != 401 || body["step"] != "enroll" || in {
		t.Fatalf("first sign-in should ask to enroll: %d %v", status, body)
	}
	secret := body["secret"].(string)
	if !strings.HasPrefix(body["otpauthUrl"].(string), "otpauth://totp/Trailkeep:dana?secret="+secret) {
		t.Fatalf("otpauth url: %v", body["otpauthUrl"])
	}
	if _, _, in := try("000000"); in {
		t.Fatal("wrong enrollment code signed in")
	}
	code, _ := totpCode(secret, time.Now().Unix()/30)
	if status, body, in := try(code); status != 200 || !in {
		t.Fatalf("enrollment with the right code: %d %v", status, body)
	}
	// later sign-ins ask for the code; the same code can't be replayed
	if status, body, _ := try(""); status != 401 || body["step"] != "code" {
		t.Fatalf("enrolled sign-in without code: %d %v", status, body)
	}
	if _, _, in := try(code); in {
		t.Fatal("replayed code accepted")
	}
	// a wrong password never reveals the 2FA step
	resp, _ := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"username":"dana","password":"nope-nope-nope"}`))
	var b map[string]any
	json.NewDecoder(resp.Body).Decode(&b)
	if b["step"] != nil {
		t.Fatalf("wrong password leaked the 2FA step: %v", b)
	}
	// admin reset: enroll again
	must(t, store.ResetTOTP("dana"))
	if _, body, _ := try(""); body["step"] != "enroll" {
		t.Fatalf("after reset: %v", body)
	}
}

func TestPhonesUseAppPasswordsOnly(t *testing.T) {
	srv, _ := setup(t)
	// the web password of bob is "bob-password"; give him a new app password from the web
	c := login(t, srv.URL, "bob", "bob-password")
	req, _ := http.NewRequest("POST", srv.URL+"/api/app-passwords", strings.NewReader(`{"label":"Pixel"}`))
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	var out struct {
		Config map[string]any `json:"config"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	pw, _ := out.Config["password"].(string)
	if len(pw) != 32 || out.Config["username"] != "bob" || out.Config["auth"] != true {
		t.Fatalf("app settings: %v", out.Config)
	}
	if r, _ := pub(t, srv.URL, "bob", pw, ""); r.StatusCode != 200 {
		t.Fatalf("new app password rejected: %d", r.StatusCode)
	}
	// web sign-in with an app password must fail
	resp, _ = http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"username":"bob","password":"`+pw+`"}`))
	if resp.StatusCode != 401 {
		t.Fatalf("app password signed in to the web: %d", resp.StatusCode)
	}
	// phones can't mint more phone passwords
	req, _ = http.NewRequest("POST", srv.URL+"/api/app-passwords", strings.NewReader(`{}`))
	req.SetBasicAuth("bob", pw)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 403 {
		t.Fatalf("phone created an app password: %d", resp.StatusCode)
	}
	// revoking it locks that phone out
	list := get(t, srv.URL+"/api/app-passwords", c)
	var phones []AppPassword
	json.NewDecoder(list.Body).Decode(&phones)
	list.Body.Close()
	for _, p := range phones {
		if p.Label == "Pixel" {
			req, _ = http.NewRequest("DELETE", fmt.Sprintf("%s/api/app-passwords/%d", srv.URL, p.ID), nil)
			req.AddCookie(c)
			http.DefaultClient.Do(req)
		}
	}
	if r, _ := pub(t, srv.URL, "bob", pw, ""); r.StatusCode != 401 {
		t.Fatalf("revoked app password still works: %d", r.StatusCode)
	}
}

func TestSOSAlertsTheGroupOnce(t *testing.T) {
	got := make(chan *http.Request, 10)
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Clone(r.Context())
	}))
	defer ntfy.Close()
	srv, store := setup(t)
	// setup() builds its own Server; rebuild one with an alerter on the same store
	sealer, _ := NewSealer(make([]byte, 32))
	s := &Server{store: store, sealer: sealer, events: NewEvents(), skip2FA: true,
		alerter: &Alerter{ntfyURL: ntfy.URL, client: http.DefaultClient}}
	srv.Close()
	srv = httptest.NewServer(s.Routes())
	defer srv.Close()

	send := func(body string) {
		req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(body))
		req.SetBasicAuth("alice", "alice-password")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
	}
	send(`{"_type":"location","lat":1,"lon":1,"tst":10,"sos":true,"sosReason":"crash"}`)
	send(`{"_type":"location","lat":1,"lon":1,"tst":20,"sos":true,"sosReason":"crash"}`) // still active: no second alert
	select {
	case r := <-got:
		bob, _ := store.UserByName("bob")
		bobTopic, _ := store.AlertTopic(bob.ID)
		if r.URL.Path != "/"+bobTopic || r.Header.Get("Priority") != "urgent" || !strings.Contains(r.Header.Get("Title"), "Alice may have been in a crash") {
			t.Fatalf("alert: path %s, headers %v", r.URL.Path, r.Header)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no SOS alert sent")
	}
	select {
	case r := <-got:
		t.Fatalf("second alert for the same SOS: %v", r.Header.Get("Title"))
	case <-time.After(300 * time.Millisecond):
	}
	send(`{"_type":"location","lat":1,"lon":1,"tst":30,"sos":false}`)
	select {
	case r := <-got:
		if r.Header.Get("Title") != "Alice is safe" {
			t.Fatalf("all-clear title: %q", r.Header.Get("Title"))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no all-clear sent")
	}
	// carol shares no group with alice: never alerted (only bob's topic was used above)
}

func TestEachPhoneGetsItsOwnDeviceName(t *testing.T) {
	for label, want := range map[string]string{"Pixel": "pixel", "Mila's Pixel 8": "mila-s-pixel-8", "": "phone-7", "Phone": "phone-7", "📱": "phone-7"} {
		if got := deviceIDFor(label, 7); got != want || !validDevice(got) {
			t.Errorf("%q: got %q, want %q", label, got, want)
		}
	}
}

func TestRoutesWithTheWebAppEnabled(t *testing.T) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html>app"), 0o644))
	store, _ := OpenStore(filepath.Join(t.TempDir(), "t.db"), testSealer(t))
	sealer, _ := NewSealer(make([]byte, 32))
	srv := httptest.NewServer((&Server{store: store, sealer: sealer, events: NewEvents(), webDir: dir}).Routes()) // panics on a route conflict
	defer srv.Close()
	if r := get(t, srv.URL+"/join/abc", nil); r.StatusCode != 200 {
		t.Fatalf("web app page: %d", r.StatusCode)
	}
	resp, _ := http.Post(srv.URL+"/api/nope", "application/json", strings.NewReader("{}"))
	if resp.StatusCode != 404 {
		t.Fatalf("unknown API POST: %d, want 404", resp.StatusCode)
	}
	if r := get(t, srv.URL+"/api/nope", nil); r.StatusCode != 404 {
		t.Fatalf("unknown API GET: %d, want 404 (not the web page)", r.StatusCode)
	}
}

func TestExistingAccountJoinsWithInvite(t *testing.T) {
	srv, _ := setup(t)
	c := login(t, srv.URL, "alice", "alice-password")
	req, _ := http.NewRequest("POST", srv.URL+"/api/invites", strings.NewReader(`{}`))
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	var inv struct{ URL string }
	json.NewDecoder(resp.Body).Decode(&inv)
	code := inv.URL[strings.LastIndex(inv.URL, "/")+1:]
	join := func(user, pass string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+"/api/invites/"+code+"/join", nil)
		req.SetBasicAuth(user, pass) // carol's phone, with its app password
		r, err := http.DefaultClient.Do(req)
		must(t, err)
		return r
	}
	if r := join("admin", "admin"); r.StatusCode == 200 {
		t.Fatal("admin joined a group")
	}
	r := join("carol", "carol-password")
	var g Group
	json.NewDecoder(r.Body).Decode(&g)
	if r.StatusCode != 200 || g.Name != "family" {
		t.Fatalf("carol join: %d %v", r.StatusCode, g)
	}
	if r := join("carol", "carol-password"); r.StatusCode != 410 {
		t.Fatalf("second use: %d, want 410", r.StatusCode)
	}
	if _, friends := pub(t, srv.URL, "carol", "carol-password", "carol"); len(friends) == 0 {
		t.Fatal("carol should now see her new group")
	}
}

func TestAdminSetPasswordMustBeChangedAtFirstSignIn(t *testing.T) {
	srv, store := setup(t)
	must(t, store.SetTemporaryPassword("alice", "given-by-admin"))
	try := func(body string) (int, map[string]any) {
		r, err := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(body))
		must(t, err)
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		r.Body.Close()
		return r.StatusCode, m
	}
	if code, m := try(`{"username":"alice","password":"given-by-admin"}`); code != 401 || m["step"] != "change" {
		t.Fatalf("first sign-in: %d %v, want the change step", code, m)
	}
	if code, _ := try(`{"username":"alice","password":"given-by-admin","newPassword":"given-by-admin"}`); code != 400 {
		t.Fatalf("same password again: %d", code)
	}
	if code, _ := try(`{"username":"alice","password":"given-by-admin","newPassword":"short"}`); code != 400 {
		t.Fatalf("short password: %d", code)
	}
	if code, _ := try(`{"username":"alice","password":"given-by-admin","newPassword":"alices-own-pass"}`); code != 200 {
		t.Fatalf("change: %d", code)
	}
	if code, _ := try(`{"username":"alice","password":"given-by-admin"}`); code != 401 {
		t.Fatal("the admin's password still works")
	}
	login(t, srv.URL, "alice", "alices-own-pass")
	// Phones are unaffected: they use their own app passwords
	if resp, _ := pub(t, srv.URL, "alice", "alice-password", "alice"); resp.StatusCode != 200 {
		t.Fatalf("phone: %d", resp.StatusCode)
	}
}

func testSealer(t *testing.T) *Sealer {
	s, err := NewSealer(make([]byte, 32))
	must(t, err)
	return s
}

// What a copied database shows without the key: no names, group names, topics or exact times.
func TestNamesTopicsAndTimesAreNotInClear(t *testing.T) {
	srv, store := setup(t)
	if _, err := store.AlertTopic(1); err != nil {
		t.Fatal(err)
	}
	var clear int
	store.db.QueryRow(`SELECT COUNT(*) FROM users WHERE typeof(display_name) = 'text' OR typeof(alert_topic) = 'text'`).Scan(&clear)
	if clear != 0 {
		t.Fatalf("%d users with a display name or alert topic in clear", clear)
	}
	var name string
	store.db.QueryRow(`SELECT name FROM groups`).Scan(&name)
	if name == "family" || len(name) != 64 {
		t.Fatalf("group name stored as %q, want a 64-hex lookup hash", name)
	}
	var maxDay int64
	store.db.QueryRow(`SELECT MAX(tst) FROM locations`).Scan(&maxDay)
	if maxDay > 10000000 {
		t.Fatalf("exact time %d stored in clear, want a day number", maxDay)
	}
	// ...and everything still reads back through the server
	c := login(t, srv.URL, "alice", "alice-password")
	r := get(t, srv.URL+"/api/groups", c)
	var groups []GroupWithMembers
	json.NewDecoder(r.Body).Decode(&groups)
	if len(groups) != 1 || groups[0].Name != "family" || groups[0].Members[0].Name != "Alice" {
		t.Fatalf("groups read back as %+v", groups)
	}
}

// A database from before this version: clear names, group names, topics and times get sealed at start.
func TestOldDatabaseIsSealedOnStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	store, _ := OpenStore(path, testSealer(t))
	store.db.Exec(`INSERT INTO users (username, display_name, password_hash, created_at, alert_topic) VALUES ('dora', 'Dora Old', 'x', 0, 'tk-old')`)
	store.db.Exec(`INSERT INTO groups (name) VALUES ('Hikers')`)
	store.db.Exec(`INSERT INTO memberships (group_id, user_id) SELECT g.id, u.id FROM groups g, users u`)
	store.db.Exec(`INSERT INTO locations (user_id, device, tst, data) VALUES (1, 'phone', 1800000000, x'00')`)
	store.db.Close()

	store, err := OpenStore(path, testSealer(t))
	must(t, err)
	u, err := store.UserByName("dora")
	if err != nil || u.DisplayName != "Dora Old" {
		t.Fatalf("display name after sealing: %v %v", u, err)
	}
	if topic, _ := store.AlertTopic(u.ID); topic != "tk-old" {
		t.Fatalf("alert topic after sealing: %q", topic)
	}
	if gs, _ := store.MyGroups(u.ID); len(gs) != 1 || gs[0].Name != "Hikers" {
		t.Fatalf("group after sealing: %+v", gs)
	}
	must(t, store.Join("Hikers", "dora")) // found by name through the lookup hash
	var day int64
	store.db.QueryRow(`SELECT tst FROM locations`).Scan(&day)
	if day != 1800000000/86400 {
		t.Fatalf("time not turned into a day: %d", day)
	}
}

// Deleting an account from the admin panel signs its phones out for good and removes its data.
func TestDeletingAnAccountRevokesItsPhones(t *testing.T) {
	srv, store := setup(t)
	if r, _ := pub(t, srv.URL, "bob", "bob-password", "bob"); r.StatusCode != 200 {
		t.Fatalf("bob's phone before: %d", r.StatusCode)
	}
	bobWeb := login(t, srv.URL, "bob", "bob-password")
	ac := login(t, srv.URL, "admin", "admin")
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/admin/users/bob", nil)
	req.AddCookie(ac)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if r, _ := pub(t, srv.URL, "bob", "bob-password", "bob"); r.StatusCode != 401 {
		t.Fatalf("bob's phone after deletion: %d, want 401", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/me", bobWeb); r.StatusCode != 401 {
		t.Fatalf("bob's web session after deletion: %d, want 401", r.StatusCode)
	}
	for _, table := range []string{"app_passwords", "sessions", "locations", "last_locations", "memberships"} {
		var n int
		store.db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE user_id NOT IN (SELECT id FROM users)`).Scan(&n)
		if n != 0 {
			t.Errorf("%d rows of the deleted account left in %s", n, table)
		}
	}
	// alice no longer gets bob in her friend list
	if _, friends := pub(t, srv.URL, "alice", "alice-password", "alice"); len(friends) != 0 {
		for _, f := range friends {
			if strings.Contains(fmt.Sprint(f["topic"]), "/bob/") {
				t.Fatalf("alice still sees bob: %v", f)
			}
		}
	}
}

func TestSecurityHeadersAndOrigin(t *testing.T) {
	srv, _ := setup(t)
	r := get(t, srv.URL+"/api/me", nil)
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if r.Header.Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	req, _ := http.NewRequest("POST", srv.URL+"/api/login", strings.NewReader(`{"username":"alice","password":"alice-password"}`))
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	if resp.StatusCode != 403 {
		t.Fatalf("cross-site sign-in: %d, want 403", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", srv.URL+"/api/login", strings.NewReader(`{"username":"alice","password":"alice-password"}`))
	req.Header.Set("Origin", srv.URL)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 200 {
		t.Fatalf("same-site sign-in: %d", resp.StatusCode)
	}
}

func TestTooManyWrongPasswordsIsRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: each wrong password waits 0.5 s")
	}
	srv, _ := setup(t)
	try := func(pw string) int {
		r, err := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"username":"alice","password":"`+pw+`"}`))
		must(t, err)
		r.Body.Close()
		return r.StatusCode
	}
	for i := 0; i < maxFailuresPerIP; i++ {
		if c := try("wrong-guess"); c != 401 {
			t.Fatalf("guess %d: %d", i, c)
		}
	}
	if c := try("alice-password"); c != 429 {
		t.Fatalf("after %d wrong guesses even the right password: %d, want 429", maxFailuresPerIP, c)
	}
}

func TestNamesAreChecked(t *testing.T) {
	_, store := setup(t)
	if _, err := store.AddUser("eve", "Eve\r\nX-Evil: 1", "eve-password-1", false); err == nil {
		t.Fatal("a name with a line break was accepted")
	}
	if _, err := store.AddUser("eve", strings.Repeat("e", 61), "eve-password-1", false); err == nil {
		t.Fatal("a 61-character name was accepted")
	}
	if _, err := store.AddUser("eve", "Ève Ünïcode 李", "eve-password-1", false); err != nil {
		t.Fatalf("a normal international name was refused: %v", err)
	}
	if _, err := store.CreateGroup("Hikers\nX"); err == nil {
		t.Fatal("a group name with a line break was accepted")
	}
}

// A dev server or reverse proxy that rewrites Host must not lock people out of signing in.
func TestOriginCheckAcceptsProxiesAndThePublicAddress(t *testing.T) {
	_, store := setup(t)
	s := &Server{store: store, sealer: testSealer(t), events: NewEvents(), skip2FA: true, publicURL: "https://track.example.org"}
	srv := httptest.NewServer(s.Routes())
	defer srv.Close()
	try := func(origin, fwdHost string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/api/login", strings.NewReader(`{"username":"alice","password":"alice-password"}`))
		req.Header.Set("Origin", origin)
		if fwdHost != "" {
			req.Header.Set("X-Forwarded-Host", fwdHost)
		}
		r, err := http.DefaultClient.Do(req)
		must(t, err)
		r.Body.Close()
		return r.StatusCode
	}
	if c := try("https://track.example.org", ""); c != 200 {
		t.Fatalf("public address: %d", c)
	}
	if c := try("http://localhost:5173", "localhost:5173"); c != 200 {
		t.Fatalf("proxy with X-Forwarded-Host: %d", c)
	}
	if c := try("https://evil.example", ""); c != 403 {
		t.Fatalf("other site: %d, want 403", c)
	}
}

func TestTOTPStepIsSealed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	store, _ := OpenStore(path, testSealer(t))
	u, err := store.AddUser("erin", "", "erin-password", false)
	must(t, err)
	readBack := func(s *Store) (typ string, step int64) {
		s.db.QueryRow(`SELECT typeof(totp_last_step) FROM users WHERE id = ?`, u.ID).Scan(&typ)
		st, err := s.TOTP(s.sealer, u)
		must(t, err)
		return typ, st.LastStep
	}
	if typ, step := readBack(store); typ != "integer" || step != 0 {
		t.Fatalf("fresh user: %s %d", typ, step)
	}
	must(t, store.UseTOTPStep(u, 59932788))
	if typ, step := readBack(store); typ != "blob" || step != 59932788 {
		t.Fatalf("after use: %s %d", typ, step)
	}
	// A plain value from an older version is sealed at the next start
	store.db.Exec(`UPDATE users SET totp_last_step = 59932790 WHERE id = ?`, u.ID)
	store.db.Close()
	store, _ = OpenStore(path, testSealer(t))
	if typ, step := readBack(store); typ != "blob" || step != 59932790 {
		t.Fatalf("after migration: %s %d", typ, step)
	}
}

func TestWebSeesSOSFromTheSOSTable(t *testing.T) {
	srv, store := setup(t)
	send := func(body string) {
		req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(body))
		req.SetBasicAuth("bob", "bob-password")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
	}
	c := login(t, srv.URL, "alice", "alice-password")
	bob := func() map[string]any {
		r := get(t, srv.URL+"/api/0/last", c)
		defer r.Body.Close()
		var last []map[string]any
		json.NewDecoder(r.Body).Decode(&last)
		for _, l := range last {
			if l["username"] == "bob" {
				return l
			}
		}
		t.Fatal("bob missing")
		return nil
	}
	send(`{"_type":"location","lat":1,"lon":1,"tst":10,"sos":true,"sosReason":"fall"}`)
	if b := bob(); b["sos"] != true || b["sosReason"] != "fall" || b["sosSince"] == nil {
		t.Fatalf("during SOS: %v", b)
	}
	// A later message without the flag doesn't end it; only "sos": false does
	send(`{"_type":"location","lat":1,"lon":1,"tst":20}`)
	if b := bob(); b["sos"] != true {
		t.Fatalf("SOS lost on a plain location: %v", b)
	}
	send(`{"_type":"location","lat":1,"lon":1,"tst":30,"sos":false}`)
	if b := bob(); b["sos"] != nil || b["sosReason"] != nil {
		t.Fatalf("after all-clear: %v", b)
	}
	// A stale flag in the stored message is ignored when the sos table says clear
	u, _ := store.UserByName("bob")
	must(t, store.AddLocation(testSealer(t), u, "phone", 40, []byte(`{"_type":"location","lat":1,"lon":1,"tst":40,"sos":true}`)))
	if b := bob(); b["sos"] != nil {
		t.Fatalf("stale flag shown: %v", b)
	}
}

func TestRevokingAPhoneTakesItOffTheMap(t *testing.T) {
	srv, store := setup(t)
	alice, _ := store.UserByName("alice")
	_, err := store.AddAppPassword(alice, "Pixel", "pixel-pw")
	must(t, err)
	for dev, pw := range map[string]string{"phone": "alice-password", "pixel": "pixel-pw"} {
		req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(`{"_type":"location","lat":1,"lon":1,"tst":1}`))
		req.SetBasicAuth("alice", pw)
		req.Header.Set("X-Limit-D", dev)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
	}
	devices := func() (out []string) {
		locs, err := store.LastLocations(store.sealer, []string{"alice"})
		must(t, err)
		for _, l := range locs {
			out = append(out, l["device"].(string))
		}
		return
	}
	if d := devices(); len(d) != 2 {
		t.Fatalf("before: %v", d)
	}
	phones, _ := store.AppPasswords(alice.ID)
	for _, p := range phones {
		if p.Label == "Pixel" {
			must(t, store.DeleteAppPassword(alice.ID, p.ID))
		}
	}
	if d := devices(); len(d) != 1 || d[0] != "phone" {
		t.Fatalf("after revoking Pixel: %v", d)
	}
}

func TestSilentPhonesAlertOncePerSilence(t *testing.T) {
	got := make(chan *http.Request, 10)
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Clone(r.Context()) }))
	defer ntfy.Close()
	srv, store := setup(t)
	s := &Server{store: store, sealer: store.sealer, alerter: &Alerter{ntfyURL: ntfy.URL, client: http.DefaultClient}}
	pub(t, srv.URL, "alice", "alice-password", "") // alice's phone reports now; bob's and carol's never did

	s.alertSilentPhones(time.Now(), time.Hour) // reported just now: nothing
	s.alertSilentPhones(time.Now().Add(2*time.Hour), time.Hour)
	s.alertSilentPhones(time.Now().Add(3*time.Hour), time.Hour) // already told
	if len(got) != 1 {
		t.Fatalf("want 1 alert, got %d", len(got))
	}
	r := <-got
	if topic, _ := store.AlertTopic(1); r.URL.Path != "/"+topic || r.Header.Get("Title") != "Trailkeep stopped reporting" {
		t.Fatalf("alert went to %s (%q)", r.URL.Path, r.Header.Get("Title"))
	}
	pub(t, srv.URL, "alice", "alice-password", "") // back: the next silence alerts again
	s.alertSilentPhones(time.Now().Add(2*time.Hour), time.Hour)
	if len(got) != 1 {
		t.Fatalf("after reporting again: want a new alert, got %d", len(got))
	}
	<-got
	// Paused on purpose (m = -1): no alert
	req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(`{"_type":"location","lat":1,"lon":1,"tst":5,"m":-1}`))
	req.SetBasicAuth("alice", "alice-password")
	req.Header.Set("X-Limit-D", "phone")
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	s.alertSilentPhones(time.Now().Add(5*time.Hour), time.Hour)
	if len(got) != 0 {
		t.Fatalf("paused phone was alerted")
	}
}
