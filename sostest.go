package main

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Test SOS: an admin checks that alerts reach phones. Nothing about it may look like a real SOS.
//
// The marker rides on the recipient's OWN location in the /pub answer, as "sosTest": <sent at,
// unix seconds>. Why there, and not as a pseudo-friend or a new message type:
//   - Every OwnTracks app ignores JSON keys it doesn't know (Android: kotlinx ignoreUnknownKeys),
//     so stock apps show nothing; a pseudo-friend would put a fake person on their map.
//   - An unknown "_type" is NOT safe: Android decodes the /pub answer as one array of known
//     types, so one unknown element fails the whole answer and every friend disappears.
//   - No "sos" or "sosReason" is touched, so no app (stock, old Trailkeep or new) can mistake it
//     for a real SOS, and nobody appears in SOS on any map.
// The ntfy push says TEST in its title for people who only have the ntfy app.

var testSOSDuration = 2 * time.Minute // also the rate limit; a variable so tests run fast

type testSOS struct {
	mu         sync.Mutex
	sentAt     time.Time
	recipients map[string]bool             // usernames
	received   map[string]map[string]int64 // username -> device -> when its phone confirmed (unix)
}

// active: the test's id (its send time) if this person is a recipient of a running test.
func (t *testSOS) active(username string) (int64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.sentAt) >= testSOSDuration || !t.recipients[username] {
		return 0, false
	}
	return t.sentAt.Unix(), true
}

// markTestSOS adds the test marker to this person's own locations in a /pub answer.
func (s *Server) markTestSOS(out []map[string]any, username string) {
	id, ok := s.testSOS.active(username)
	if !ok {
		return
	}
	for _, m := range out {
		if m["_type"] == "location" && strings.HasPrefix(fmt.Sprint(m["topic"]), "owntracks/"+username+"/") {
			m["sosTest"] = id
		}
	}
}

// adminTestSOS: POST {"groupId": id|null}; null sends to everyone. Answers {"recipients": n}.
func (s *Server) adminTestSOS(w http.ResponseWriter, r *http.Request, admin *User) {
	var in struct{ GroupID *int64 }
	if !decode(w, r, &in) {
		return
	}
	var usernames []string
	if in.GroupID == nil {
		users, err := s.store.AllUsers()
		if err != nil {
			http.Error(w, "Could not load people.", http.StatusInternalServerError)
			return
		}
		for _, u := range users {
			if !u.Admin {
				usernames = append(usernames, u.Username)
			}
		}
	} else {
		groups, err := s.store.AllGroups()
		if err != nil {
			http.Error(w, "Could not load groups.", http.StatusInternalServerError)
			return
		}
		found := false
		for _, g := range groups {
			if g.ID == *in.GroupID {
				found = true
				for _, m := range g.Members {
					usernames = append(usernames, m.Username)
				}
			}
		}
		if !found {
			http.Error(w, "No such group.", http.StatusNotFound)
			return
		}
	}
	if len(usernames) == 0 {
		http.Error(w, "Nobody to send it to. Add people first.", http.StatusBadRequest)
		return
	}
	var topics []string
	for _, name := range usernames {
		u, err := s.store.UserByName(name)
		if err != nil {
			http.Error(w, "Could not load alert settings.", http.StatusInternalServerError)
			return
		}
		t, err := s.store.AlertTopic(u.ID)
		if err != nil {
			http.Error(w, "Could not load alert settings.", http.StatusInternalServerError)
			return
		}
		topics = append(topics, t)
	}

	s.testSOS.mu.Lock()
	if wait := testSOSDuration - time.Since(s.testSOS.sentAt); wait > 0 {
		s.testSOS.mu.Unlock()
		http.Error(w, fmt.Sprintf("A test was just sent. Try again in %d seconds.", int(wait.Seconds())+1), http.StatusTooManyRequests)
		return
	}
	s.testSOS.sentAt = time.Now()
	s.testSOS.recipients = map[string]bool{}
	s.testSOS.received = map[string]map[string]int64{}
	for _, name := range usernames {
		s.testSOS.recipients[name] = true
	}
	s.testSOS.mu.Unlock()
	for _, name := range usernames {
		s.sosStreams.Notify("test:" + name)
	}

	log.Printf("sos: TEST sent by %s to %d people (group %v)", admin.Username, len(usernames), groupLabel(in.GroupID))
	go s.alerter.push(topics, "TEST: Trailkeep test alert from your admin",
		"This is only a test, nobody needs help. If you see this, SOS alerts reach this phone.", "default")
	writeJSON(w, map[string]any{"recipients": len(usernames)})
}

// handleTestSOSAck: a phone confirms a test reached it: POST {"id": <the test's sosTest>, "device": "..."}.
// That proves the phone got it, not that anyone saw it.
func (s *Server) handleTestSOSAck(w http.ResponseWriter, r *http.Request, user *User) {
	var in struct {
		ID     int64
		Device string
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Device == "" {
		in.Device = "phone"
	}
	if !validDevice(in.Device) {
		http.Error(w, "Device names use letters, digits, - and _ (up to 32).", http.StatusBadRequest)
		return
	}
	t := &s.testSOS
	t.mu.Lock()
	defer t.mu.Unlock()
	if in.ID != t.sentAt.Unix() || !t.recipients[user.Username] {
		http.Error(w, "No such test for you.", http.StatusNotFound)
		return
	}
	if t.received[user.Username] == nil {
		t.received[user.Username] = map[string]int64{}
	}
	if _, seen := t.received[user.Username][in.Device]; !seen {
		t.received[user.Username][in.Device] = time.Now().Unix()
	}
	w.WriteHeader(http.StatusNoContent)
}

// adminTestSOSStatus: GET, the last test and which phones confirmed it:
// {"sentAt": unix|null, "people": [{"username", "name", "devices": [{"device", "at"}]}]}
func (s *Server) adminTestSOSStatus(w http.ResponseWriter, r *http.Request, _ *User) {
	users, err := s.store.AllUsers()
	if err != nil {
		http.Error(w, "Could not load people.", http.StatusInternalServerError)
		return
	}
	names := map[string]string{}
	for _, u := range users {
		names[u.Username] = u.Name
	}
	type device struct {
		Device string `json:"device"`
		At     int64  `json:"at"`
	}
	type person struct {
		Username string   `json:"username"`
		Name     string   `json:"name"`
		Devices  []device `json:"devices"`
	}
	t := &s.testSOS
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sentAt.IsZero() {
		writeJSON(w, map[string]any{"sentAt": nil, "people": []person{}})
		return
	}
	people := []person{}
	for u := range t.recipients {
		p := person{Username: u, Name: names[u], Devices: []device{}}
		for d, at := range t.received[u] {
			p.Devices = append(p.Devices, device{d, at})
		}
		sort.Slice(p.Devices, func(i, j int) bool { return p.Devices[i].At < p.Devices[j].At })
		people = append(people, p)
	}
	sort.Slice(people, func(i, j int) bool { return strings.ToLower(people[i].Name) < strings.ToLower(people[j].Name) })
	writeJSON(w, map[string]any{"sentAt": t.sentAt.Unix(), "people": people})
}

func groupLabel(id *int64) string {
	if id == nil {
		return "everyone"
	}
	return fmt.Sprint(*id)
}
