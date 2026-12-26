package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// SOS alerts. A phone sends its location with "sos": true (and "sosReason": "manual", "crash" or
// "fall"); everyone who shares a group with the person gets an urgent ntfy push. "sos": false
// sends an all-clear. Trailkeep's own apps also see "sos" in friends' locations.

type Alerter struct {
	ntfyURL   string // e.g. http://localhost:8090 (self-hosted ntfy); empty: no push
	ntfyToken string // optional ntfy access token
	webURL    string // link opened from the notification
	client    *http.Client
}

var sosReasons = map[string]string{
	"crash": "may have been in a crash",
	"fall":  "may have fallen",
}

func (s *Server) handleSOS(user *User, msg map[string]any, device string) {
	active, ok := msg["sos"].(bool)
	if !ok {
		return
	}
	reason, _ := msg["sosReason"].(string)
	changed, err := s.store.SetSOS(user.ID, active, reason)
	if err != nil {
		log.Printf("sos: %s: %v", user.Username, err)
		return
	}
	if !changed {
		return // still active (or still clear): the first message already alerted
	}
	s.sosStreams.Notify(user.Username)
	topics, err := s.store.AlertTopicsFor(user.ID)
	if err != nil {
		log.Printf("sos: topics for %s: %v", user.Username, err)
		return
	}
	title, body, priority := fmt.Sprintf("%s is safe", user.DisplayName), fmt.Sprintf("%s ended the SOS.", user.DisplayName), "default"
	if active {
		what := "needs help"
		if r, ok := sosReasons[reason]; ok {
			what = r
		}
		title = fmt.Sprintf("SOS: %s %s", user.DisplayName, what)
		body = fmt.Sprintf("%s sent an SOS at %s. Open Trailkeep to see where they are.", user.DisplayName, time.Now().Format("15:04"))
		priority = "urgent"
	}
	log.Printf("sos: %s %s (%s), alerting %d people", user.Username, map[bool]string{true: "started", false: "ended"}[active], reason, len(topics))
	go s.alerter.push(topics, title, body, priority) // never hold up the phone's request
}

func (a *Alerter) push(topics []string, title, body, priority string) {
	if a == nil || a.ntfyURL == "" {
		return
	}
	for _, topic := range topics {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.ntfyURL, "/")+"/"+topic, strings.NewReader(body))
		req.Header.Set("Title", title)
		req.Header.Set("Priority", priority)
		if a.webURL != "" {
			req.Header.Set("Click", a.webURL)
		}
		if a.ntfyToken != "" {
			req.Header.Set("Authorization", "Bearer "+a.ntfyToken)
		}
		resp, err := a.client.Do(req)
		if err != nil {
			log.Printf("sos: ntfy %s: %v", topic, err)
		} else {
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				log.Printf("sos: ntfy %s answered %d", topic, resp.StatusCode)
			}
		}
		cancel()
	}
}

// handleAlertTopic: the person's ntfy subscription (shown in the web app as a QR for the ntfy app).
func (s *Server) handleAlertTopic(w http.ResponseWriter, r *http.Request, user *User) {
	topic, err := s.store.AlertTopic(user.ID)
	if err != nil {
		http.Error(w, "Could not load your alert settings.", http.StatusInternalServerError)
		return
	}
	server := ""
	if s.alerter != nil {
		server = s.alerter.ntfyURL
	}
	writeJSON(w, map[string]any{"ntfyServer": server, "topic": topic, "enabled": server != ""})
}

// watchSilence tells people, through their own ntfy topic, when one of their phones stops reporting:
// a phone whose app was killed (battery saving, an OS update) can't warn anyone itself.
func (s *Server) watchSilence(after time.Duration) {
	for {
		s.alertSilentPhones(time.Now(), after)
		time.Sleep(10 * time.Minute)
	}
}

func (s *Server) alertSilentPhones(now time.Time, after time.Duration) {
	phones, err := s.store.SilentPhones(s.sealer, now.Add(-after).Unix())
	if err != nil {
		log.Printf("silence: %v", err)
		return
	}
	for _, p := range phones {
		topic, err := s.store.AlertTopic(p.UserID)
		if err != nil {
			log.Printf("silence: topic: %v", err)
			continue
		}
		if err := s.store.MarkSilenceAlerted(p.ID); err != nil {
			log.Printf("silence: %v", err)
			continue
		}
		hours := int(now.Sub(time.Unix(p.LastUsedAt, 0)).Hours())
		s.alerter.push([]string{topic}, "Trailkeep stopped reporting",
			fmt.Sprintf("Trailkeep on %s hasn't reported for %d hours. Open the app on it, and check that battery saving isn't stopping it.", p.Label, hours), "high")
	}
}
