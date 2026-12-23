package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebGate(t *testing.T) {
	nets, err := parseNets("192.168.0.0/24, 10.8.0.5")
	must(t, err)
	if _, err := parseNets("192.168.0.0/33"); err == nil {
		t.Fatal("bad network accepted")
	}
	h := webGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), nets)
	code := func(method, path, from string, basic bool) int {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = from + ":5555"
		if basic {
			r.SetBasicAuth("bob", "x")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	outside, home, vpn := "203.0.113.9", "192.168.0.42", "10.8.0.5"
	for _, c := range []struct {
		method, path, from string
		basic              bool
		want               int
	}{
		{"GET", "/", home, false, 200},
		{"GET", "/", vpn, false, 200},
		{"GET", "/", "10.8.0.6", false, 403},
		{"GET", "/", outside, false, 403},
		{"POST", "/api/login", outside, false, 403},
		{"POST", "/api/login", outside, true, 403}, // Basic auth doesn't open the web sign-in
		{"GET", "/api/0/last", outside, true, 403},
		{"POST", "/api/admin/test-sos", outside, true, 403},
		{"POST", "/pub", outside, false, 200},
		{"GET", "/healthz", outside, false, 200},
		{"GET", "/api/sos/stream", outside, true, 200},
		{"GET", "/api/sos/stream", outside, false, 403}, // a browser on the stream: cookie only
		{"GET", "/api/groups", outside, true, 200},
		{"POST", "/api/groups/3/leave", outside, true, 200},
		{"POST", "/api/invites", outside, true, 200},
		{"POST", "/api/invites/abc/join", outside, true, 200},
		{"POST", "/api/invites/abc/accept", outside, true, 403},
	} {
		if got := code(c.method, c.path, c.from, c.basic); got != c.want {
			t.Errorf("%s %s from %s (basic %v): %d, want %d", c.method, c.path, c.from, c.basic, got, c.want)
		}
	}
	open := webGate(http.NotFoundHandler(), nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = outside + ":5555"
	if open.ServeHTTP(w, r); w.Code != 404 {
		t.Errorf("no allow-list should let everyone through, got %d", w.Code)
	}
}

func TestClientIPTakesTheProxysEntry(t *testing.T) {
	trustForwarded = true
	defer func() { trustForwarded = false }()
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.17.0.1:4000"
	r.Header.Set("X-Forwarded-For", "192.168.0.42, 203.0.113.9") // first one typed by the client
	if got := clientIP(r); got != "203.0.113.9" {
		t.Fatalf("got %s, want the address nginx added", got)
	}
}
