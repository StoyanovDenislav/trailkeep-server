package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Read side: latest positions, history, live events, and serving the web app.

func (s *Server) handleLast(w http.ResponseWriter, r *http.Request, user *User) {
	circle, err := s.store.Circle(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	last, err := s.store.LastLocations(s.sealer, circle)
	if err != nil {
		log.Printf("last: %v", err)
		http.Error(w, "Could not load locations.", http.StatusInternalServerError)
		return
	}
	sos, err := s.store.ActiveSOS()
	if err != nil {
		log.Printf("last: sos: %v", err)
		http.Error(w, "Could not load locations.", http.StatusInternalServerError)
		return
	}
	for _, loc := range last {
		delete(loc, "sos")
		delete(loc, "sosReason")
		if a, ok := sos[fmt.Sprint(loc["username"])]; ok {
			loc["sos"], loc["sosReason"], loc["sosSince"] = true, a.Reason, a.Since
		}
	}
	writeJSON(w, last)
}

// handleLocations: /api/0/locations?user=&device=&from=&to= (UTC, 2006-01-02T15:04:05), recorder-compatible.
func (s *Server) handleLocations(w http.ResponseWriter, r *http.Request, user *User) {
	q := r.URL.Query()
	circle, err := s.store.Circle(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	if !toSet(circle)[q.Get("user")] {
		http.Error(w, "That person is not in your groups.", http.StatusForbidden)
		return
	}
	from, err1 := time.Parse("2006-01-02T15:04:05", q.Get("from"))
	to, err2 := time.Parse("2006-01-02T15:04:05", q.Get("to"))
	if err1 != nil || err2 != nil {
		http.Error(w, "from and to must look like 2026-12-22T00:00:00 (UTC).", http.StatusBadRequest)
		return
	}
	data, err := s.store.History(s.sealer, q.Get("user"), q.Get("device"), from.Unix(), to.Unix())
	if err != nil {
		log.Printf("locations: %v", err)
		http.Error(w, "Could not load the history.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"count": len(data), "data": data})
}

// handleEvents streams "location" events whenever someone in the circle posts (Server-Sent Events).
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, user *User) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported.", http.StatusInternalServerError)
		return
	}
	circle, err := s.store.Circle(user.ID)
	if err != nil {
		http.Error(w, "Could not load your groups.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch := s.events.Subscribe(toSet(circle))
	defer s.events.Unsubscribe(ch)
	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case who := <-ch:
			fmt.Fprintf(w, "event: location\ndata: %q\n\n", who)
			flusher.Flush()
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleWeb(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.webDir, filepath.Clean("/"+r.URL.Path))
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		path = filepath.Join(s.webDir, "index.html") // single-page app
	}
	http.ServeFile(w, r, path)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

// Events fans out "username posted" to browser streams whose circle includes that username.
type Events struct {
	mu   sync.Mutex
	subs map[chan string]map[string]bool
}

func NewEvents() *Events { return &Events{subs: map[chan string]map[string]bool{}} }

func (e *Events) Subscribe(circle map[string]bool) chan string {
	ch := make(chan string, 8)
	e.mu.Lock()
	if e.subs == nil { // the zero Events works too
		e.subs = map[chan string]map[string]bool{}
	}
	e.subs[ch] = circle
	e.mu.Unlock()
	return ch
}

func (e *Events) Unsubscribe(ch chan string) {
	e.mu.Lock()
	delete(e.subs, ch)
	e.mu.Unlock()
}

func (e *Events) Notify(username string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for ch, circle := range e.subs {
		if circle[username] || circle["*"] { // "*": every event (SOS streams filter by their current circle)
			select {
			case ch <- username:
			default: // a slow browser misses a ping, not the data: it refetches on the next one
			}
		}
	}
}
