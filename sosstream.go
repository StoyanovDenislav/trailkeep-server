package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SOS stream: GET /api/sos/stream keeps one quiet connection open per phone so an SOS reaches it
// within seconds even while it sleeps (how ntfy's "instant delivery" works, without Google).
// Each event is a JSON array in exactly the shape of the /pub answer, so the apps reuse their parser:
//   - on connect: everyone in the circle, so a reconnecting phone learns of an SOS in progress;
//   - when someone in the circle starts or ends an SOS;
//   - when an admin test SOS targets this phone (the "sosTest" marker on its own entry).
// The phone's own entries are left out (except to carry the test marker, without "sos"), so its
// own SOS never comes back as an alarm. Between events: a comment line every sosKeepalive.

var sosKeepalive = 4 * time.Minute // a variable so tests run fast

const maxSOSStreamsPerUser = 5

type sosStreams struct {
	Events  // keys: circle usernames (an SOS changed) and "test:<username>" (a test for that person)
	mu      sync.Mutex
	perUser map[int64]int
}

func (h *sosStreams) open(userID int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perUser == nil {
		h.perUser = map[int64]int{}
	}
	if h.perUser[userID] >= maxSOSStreamsPerUser {
		return false
	}
	h.perUser[userID]++
	return true
}

func (h *sosStreams) close(userID int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perUser[userID]--; h.perUser[userID] <= 0 {
		delete(h.perUser, userID)
	}
}

func (s *Server) handleSOSStream(w http.ResponseWriter, r *http.Request, user *User) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported.", http.StatusInternalServerError)
		return
	}
	if user.IsAdmin {
		http.Error(w, "Admin accounts are not shared on the map. Use a personal account on phones.", http.StatusForbidden)
		return
	}
	circle, err := s.store.Circle(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	if !s.sosStreams.open(user.ID) {
		http.Error(w, "Too many open SOS streams for this account.", http.StatusTooManyRequests)
		return
	}
	defer s.sosStreams.close(user.ID)
	// Every event, checked against the circle as it is now: a group joined after this connection opened
	// (or a server wiped and set up again) must not hold a friend's SOS back until the next reconnect.
	ch := s.sosStreams.Subscribe(map[string]bool{"*": true})
	defer s.sosStreams.Unsubscribe(ch)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: don't buffer this response
	send := func() bool {
		data, err := json.Marshal(s.sosPayload(circle, user.Username))
		if err != nil {
			log.Printf("sos stream: %s: %v", user.Username, err)
			return false
		}
		_, err = fmt.Fprintf(w, "event: sos\ndata: %s\n\n", data)
		flusher.Flush()
		return err == nil
	}
	if !send() {
		return
	}
	ping := time.NewTicker(sosKeepalive)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case who := <-ch:
			if who == user.Username {
				continue // our own SOS: never sent back
			}
			if strings.HasPrefix(who, "test:") {
				if who != "test:"+user.Username {
					continue // a test for someone else
				}
			} else {
				if circle, err = s.store.Circle(user.ID); err != nil {
					log.Printf("sos stream: circle of %s: %v", user.Username, err)
					continue
				}
				if !toSet(circle)[who] {
					continue // not someone we share a group with
				}
			}
			if !send() {
				return
			}
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ka\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// sosPayload: the /pub answer for this person, minus their own entries unless a test marks them.
func (s *Server) sosPayload(circle []string, username string) []map[string]any {
	last, err := s.store.LastLocations(s.sealer, circle)
	if err != nil {
		log.Printf("sos stream: last: %v", err)
		return []map[string]any{}
	}
	all := friendsPayload(last, toSet(circle))
	s.markTestSOS(all, username)
	out := all[:0]
	for _, m := range all {
		if strings.HasPrefix(fmt.Sprint(m["topic"]), "owntracks/"+username+"/") {
			if m["sosTest"] == nil {
				continue
			}
			delete(m, "sos")
		}
		out = append(out, m)
	}
	return out
}
