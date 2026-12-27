package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdminSendsATestSOS(t *testing.T) {
	old := testSOSDuration
	testSOSDuration = 300 * time.Millisecond
	t.Cleanup(func() { testSOSDuration = old })

	got := make(chan *http.Request, 10)
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Clone(r.Context()) }))
	defer ntfy.Close()
	srv, store := setup(t)
	sealer, _ := NewSealer(make([]byte, 32))
	s := &Server{store: store, sealer: sealer, events: NewEvents(), skip2FA: true,
		alerter: &Alerter{ntfyURL: ntfy.URL, client: http.DefaultClient}}
	srv.Close()
	srv = httptest.NewServer(s.Routes())
	defer srv.Close()

	send := func(c *http.Cookie, body string) (int, map[string]any) {
		req, _ := http.NewRequest("POST", srv.URL+"/api/admin/test-sos", strings.NewReader(body))
		req.AddCookie(c)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	marked := func(user string) bool { // is the marker on this person's own location in /pub?
		_, out := pub(t, srv.URL, user, user+"-password", "")
		for _, m := range out {
			if m["sosTest"] != nil {
				if m["topic"] != "owntracks/"+user+"/phone" || m["sos"] != nil || m["sosReason"] != nil {
					t.Fatalf("marker on the wrong entry or looks like a real SOS: %v", m)
				}
				return true
			}
		}
		return false
	}

	if code, _ := send(login(t, srv.URL, "alice", "alice-password"), `{"groupId":null}`); code != 403 {
		t.Fatalf("member sent a test SOS: %d", code)
	}
	ac := login(t, srv.URL, "admin", "admin")
	groups, _ := store.AllGroups()
	if code, _ := send(ac, `{"groupId":999}`); code != 404 {
		t.Fatalf("unknown group: %d", code)
	}

	// one group: alice and bob, not carol
	code, out := send(ac, fmt.Sprintf(`{"groupId":%d}`, groups[0].ID))
	if code != 200 || out["recipients"] != 2.0 {
		t.Fatalf("send to family: %d %v", code, out)
	}
	if !marked("alice") || !marked("bob") || marked("carol") {
		t.Fatal("test marker not scoped to the group")
	}
	for range 2 {
		select {
		case r := <-got:
			if !strings.HasPrefix(r.Header.Get("Title"), "TEST") || r.Header.Get("Priority") == "urgent" {
				t.Fatalf("test push could pass for a real one: %v", r.Header)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no test push")
		}
	}
	if code, _ := send(ac, `{"groupId":null}`); code != 429 {
		t.Fatalf("second test within the limit: %d", code)
	}

	// real SOS still works as before during a test, and the test never set anyone in SOS
	req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(`{"_type":"location","lat":1,"lon":1,"tst":10,"sos":true,"sosReason":"fall"}`))
	req.SetBasicAuth("alice", "alice-password")
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	select {
	case r := <-got:
		if r.Header.Get("Priority") != "urgent" || !strings.HasPrefix(r.Header.Get("Title"), "SOS: Alice") {
			t.Fatalf("real SOS changed: %v", r.Header)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no real SOS alert during a test")
	}
	_, bobSees := pub(t, srv.URL, "bob", "bob-password", "")
	for _, m := range bobSees {
		if m["_type"] == "location" && m["topic"] == "owntracks/alice/phone" && m["sos"] != true {
			t.Fatalf("real SOS missing for bob: %v", m)
		}
	}

	// after it expires: gone, and the next one (everyone) can be sent
	time.Sleep(testSOSDuration)
	if marked("alice") || marked("bob") {
		t.Fatal("test marker still there after it expired")
	}
	if code, out := send(ac, `{"groupId":null}`); code != 200 || out["recipients"] != 3.0 {
		t.Fatalf("send to everyone: %d %v", code, out)
	}
	if !marked("carol") {
		t.Fatal("everyone did not include carol")
	}
}

func TestPhonesConfirmATestSOS(t *testing.T) {
	srv, store := setup(t)
	ac := login(t, srv.URL, "admin", "admin")
	groups, _ := store.AllGroups()
	req, _ := http.NewRequest("POST", srv.URL+"/api/admin/test-sos", strings.NewReader(fmt.Sprintf(`{"groupId":%d}`, groups[0].ID)))
	req.AddCookie(ac)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	_, out := pub(t, srv.URL, "alice", "alice-password", "")
	var id any
	for _, m := range out {
		if m["sosTest"] != nil {
			id = int64(m["sosTest"].(float64))
		}
	}
	ack := func(user string, id any) int {
		req, _ := http.NewRequest("POST", srv.URL+"/api/sos/test-ack", strings.NewReader(fmt.Sprintf(`{"id":%v,"device":"pixel"}`, id)))
		req.SetBasicAuth(user, user+"-password")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := ack("alice", id); code != 204 {
		t.Fatalf("alice's receipt: %d", code)
	}
	if code := ack("carol", id); code != 404 {
		t.Fatalf("carol isn't in the test, receipt: %d", code)
	}
	if code := ack("bob", 12345); code != 404 {
		t.Fatalf("receipt for an old test: %d", code)
	}

	req, _ = http.NewRequest("GET", srv.URL+"/api/admin/test-sos", nil)
	req.AddCookie(ac)
	resp, err = http.DefaultClient.Do(req)
	must(t, err)
	var status struct {
		People []struct {
			Username string
			Devices  []struct{ Device string }
		}
	}
	json.NewDecoder(resp.Body).Decode(&status)
	resp.Body.Close()
	got := map[string]int{}
	for _, p := range status.People {
		got[p.Username] = len(p.Devices)
	}
	if len(got) != 2 || got["alice"] != 1 || got["bob"] != 0 {
		t.Fatalf("status: %+v", status)
	}
}
