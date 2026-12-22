package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Messages as stock OwnTracks apps send them in HTTP mode (fields from the OwnTracks booklet and
// the upstream Android/iOS sources). The Trailkeep server must accept every one, store the
// locations, and always answer with a JSON array (the apps parse the body as friend messages).
var stockMessages = map[string]string{
	"android location": `{"_type":"location","_id":"a1b2","acc":12,"alt":210,"batt":81,"bs":1,"conn":"w","created_at":1797926400,
		"lat":42.6977,"lon":23.3219,"m":1,"t":"p","tid":"dp","tst":1797926400,"vac":3,"vel":0,"BSSID":"aa:bb","SSID":"home","inregions":["Home"],"topic":"owntracks/test/pixel"}`,
	"ios location": `{"_type":"location","acc":5,"alt":220,"batt":64,"bs":2,"cog":90,"conn":"m","lat":42.7,"lon":23.33,"m":2,
		"p":95.2,"t":"u","tid":"ip","tst":1797926460,"vac":8,"vel":36,"inrids":["5f1d"],"motionactivities":["automotive"]}`,
	"transition": `{"_type":"transition","wtst":1797000000,"lat":42.6977,"lon":23.3219,"tst":1797926500,"acc":10,"tid":"dp","event":"enter","desc":"Home","t":"c","rid":"5f1d"}`,
	"waypoint":   `{"_type":"waypoint","desc":"Home","lat":42.6977,"lon":23.3219,"rad":100,"tst":1797000000,"rid":"5f1d"}`,
	"waypoints":  `{"_type":"waypoints","waypoints":[{"_type":"waypoint","desc":"Home","lat":42.6977,"lon":23.3219,"rad":100,"tst":1797000000}]}`,
	"card":       `{"_type":"card","name":"Test Person","tid":"dp"}`,
	"status":     `{"_type":"status","android":{"hib":0,"bo":1,"loc":0,"ps":0,"wifi":1}}`,
	"encrypted":  `{"_type":"encrypted","data":"c2VjcmV0"}`,
	"steps":      `{"_type":"steps","from":1797900000,"to":1797926400,"steps":4200}`,
}

func TestStockOwnTracksAppsWork(t *testing.T) {
	srv, store := setup(t)
	for name, body := range stockMessages {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", srv.URL+"/pub", strings.NewReader(body))
			req.SetBasicAuth("alice", "alice-password")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Limit-U", "alice") // stock apps send these; the account still decides
			req.Header.Set("X-Limit-D", "pixel")
			resp, err := http.DefaultClient.Do(req)
			must(t, err)
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d: %s", resp.StatusCode, raw)
			}
			var friends []map[string]any
			if err := json.Unmarshal(raw, &friends); err != nil {
				t.Fatalf("response is not a JSON array of messages: %s", raw)
			}
			for _, f := range friends {
				if f["_type"] != "location" && f["_type"] != "card" {
					t.Fatalf("unexpected message type for the app: %v", f)
				}
				if f["topic"] == nil || f["tid"] == nil {
					t.Fatalf("friend message without topic/tid (apps can't place it): %v", f)
				}
			}
		})
	}
	// both location styles stored, under alice/pixel, with their extra fields intact
	last, err := store.LastLocations(mustSealer(t), []string{"alice"})
	must(t, err)
	if len(last) != 1 || last[0]["device"] != "pixel" {
		t.Fatalf("alice's latest: %v", last)
	}
	if last[0]["motionactivities"] == nil || last[0]["p"] == nil {
		t.Fatalf("iOS fields were dropped from storage: %v", last[0])
	}
}

func mustSealer(t *testing.T) *Sealer {
	s, err := NewSealer(make([]byte, 32)) // same zero key as setup()
	must(t, err)
	return s
}
