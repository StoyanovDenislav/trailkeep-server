package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// stream opens the SOS stream as a phone; events get each "data:" payload, comments each ":" line.
func stream(t *testing.T, base, user string) (events chan []map[string]any, comments chan string) {
	t.Helper()
	req, _ := http.NewRequest("GET", base+"/api/sos/stream", nil)
	req.SetBasicAuth(user, user+"-password")
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream for %s: %d %s", user, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	t.Cleanup(func() { resp.Body.Close() })
	events, comments = make(chan []map[string]any, 10), make(chan string, 100)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, ":") {
				comments <- line
			} else if data, ok := strings.CutPrefix(line, "data: "); ok {
				var out []map[string]any
				if err := json.Unmarshal([]byte(data), &out); err != nil {
					t.Errorf("bad event %q: %v", data, err)
				}
				events <- out
			}
		}
	}()
	return events, comments
}

func next(t *testing.T, ch chan []map[string]any, who string) []map[string]any {
	t.Helper()
	select {
	case e := <-ch:
		return e
	case <-time.After(3 * time.Second):
		t.Fatalf("%s got no event", who)
		return nil
	}
}

func none(t *testing.T, ch chan []map[string]any, who string) {
	t.Helper()
	select {
	case e := <-ch:
		t.Fatalf("%s got an event it should not: %v", who, e)
	case <-time.After(300 * time.Millisecond):
	}
}

func entry(events []map[string]any, topic string) map[string]any {
	for _, m := range events {
		if m["_type"] == "location" && m["topic"] == topic {
			return m
		}
	}
	return nil
}

func TestSOSStream(t *testing.T) {
	old, oldTest := sosKeepalive, testSOSDuration
	sosKeepalive, testSOSDuration = 100*time.Millisecond, time.Minute
	t.Cleanup(func() { sosKeepalive, testSOSDuration = old, oldTest })
	srv, store := setup(t)
	postAlice := func(body string) {
		req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(body))
		req.SetBasicAuth("alice", "alice-password")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
	}

	resp, err := http.Get(srv.URL + "/api/sos/stream")
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("stream without a login: %d", resp.StatusCode)
	}

	// an SOS already in progress reaches a phone that connects later
	postAlice(`{"_type":"location","lat":1,"lon":1,"tst":10,"sos":true,"sosReason":"fall"}`)
	bob, bobPings := stream(t, srv.URL, "bob")
	first := next(t, bob, "bob")
	if a := entry(first, "owntracks/alice/phone"); a == nil || a["sos"] != true {
		t.Fatalf("initial state without alice's SOS: %v", first)
	}
	if entry(first, "owntracks/bob/phone") != nil || entry(first, "owntracks/carol/phone") != nil {
		t.Fatalf("initial state has bob's own entry or someone outside the circle: %v", first)
	}
	alice, _ := stream(t, srv.URL, "alice")
	next(t, alice, "alice")
	carol, _ := stream(t, srv.URL, "carol")
	if c := next(t, carol, "carol"); entry(c, "owntracks/alice/phone") != nil {
		t.Fatalf("carol sees alice: %v", c)
	}

	// the end of the SOS reaches the circle, not alice's own phone nor carol
	postAlice(`{"_type":"location","lat":1,"lon":1,"tst":20,"sos":false}`)
	if a := entry(next(t, bob, "bob"), "owntracks/alice/phone"); a == nil || a["sos"] != false {
		t.Fatalf("all-clear: %v", a)
	}
	none(t, alice, "alice")
	none(t, carol, "carol")
	postAlice(`{"_type":"location","lat":1,"lon":1,"tst":30}`) // a plain location: no event
	none(t, bob, "bob")

	select { // keepalive comments between events
	case <-bobPings:
	case <-time.After(time.Second):
		t.Fatal("no keepalive")
	}

	// a test SOS for the family marks each recipient's own entry (without "sos"); carol is not in it
	groups, _ := store.AllGroups()
	req, _ := http.NewRequest("POST", srv.URL+"/api/admin/test-sos", strings.NewReader(fmt.Sprintf(`{"groupId":%d}`, groups[0].ID)))
	req.AddCookie(login(t, srv.URL, "admin", "admin"))
	resp, err = http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	for who, ch := range map[string]chan []map[string]any{"alice": alice, "bob": bob} {
		got := next(t, ch, who)
		own := entry(got, "owntracks/"+who+"/phone")
		if own == nil || own["sosTest"] == nil || own["sos"] != nil {
			t.Fatalf("%s test event: %v", who, got)
		}
		for _, m := range got {
			if m["sosTest"] != nil && m["topic"] != "owntracks/"+who+"/phone" {
				t.Fatalf("%s got someone else's test marker: %v", who, m)
			}
		}
	}
	none(t, carol, "carol")

	// at most a few streams per account
	for range maxSOSStreamsPerUser - 2 {
		stream(t, srv.URL, "bob")
	}
	open := func() *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+"/api/sos/stream", nil)
		req.SetBasicAuth("bob", "bob-password")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		return resp
	}
	last := open()
	over := open()
	over.Body.Close()
	if over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("stream over the cap: %d", over.StatusCode)
	}
	last.Body.Close() // a closed stream frees its slot
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		again := open()
		again.Body.Close()
		if again.StatusCode == 200 {
			break
		}
		if time.Since(start) > 3*time.Second {
			t.Fatalf("slot not freed after disconnect: %d", again.StatusCode)
		}
	}
}

// A group joined after the phone's stream opened (e.g. a wiped server set up again) still delivers SOS.
func TestSOSStreamFollowsGroupChanges(t *testing.T) {
	srv, store := setup(t)
	carol, _ := stream(t, srv.URL, "carol") // carol shares no group with alice yet
	next(t, carol, "carol")
	must(t, store.Join("family", "carol"))

	req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(`{"_type":"location","lat":1,"lon":1,"tst":10,"sos":true}`))
	req.SetBasicAuth("alice", "alice-password")
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	if a := entry(next(t, carol, "carol"), "owntracks/alice/phone"); a == nil || a["sos"] != true {
		t.Fatalf("carol, who joined after connecting, got no SOS: %v", a)
	}
}
