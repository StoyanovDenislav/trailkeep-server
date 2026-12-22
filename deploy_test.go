package main

import (
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFirstRunSetupWorksOnceWithTheCode(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), testSealer(t))
	must(t, err)
	s := &Server{store: store, sealer: testSealer(t), events: NewEvents(), skip2FA: true}
	s.setup.token = "right-code"
	srv := httptest.NewServer(s.Routes())
	defer srv.Close()
	post := func(body string) int {
		r, err := http.Post(srv.URL+"/api/setup", "application/json", strings.NewReader(body))
		must(t, err)
		r.Body.Close()
		return r.StatusCode
	}
	if c := post(`{"token":"wrong","username":"boss","name":"Boss","password":"boss-password-1"}`); c != 404 {
		t.Fatalf("wrong code: %d", c)
	}
	if r := get(t, srv.URL+"/api/setup/right-code", nil); r.StatusCode != 204 {
		t.Fatalf("check right code: %d", r.StatusCode)
	}
	if c := post(`{"token":"right-code","username":"boss","name":"Boss","password":"boss-password-1"}`); c != 200 {
		t.Fatalf("setup: %d", c)
	}
	if c := post(`{"token":"right-code","username":"boss2","name":"Boss","password":"boss-password-1"}`); c != 404 {
		t.Fatalf("second use: %d, want 404", c)
	}
	u, err := store.UserByName("boss")
	if err != nil || !u.IsAdmin {
		t.Fatalf("admin not created: %v %v", u, err)
	}
	login(t, srv.URL, "boss", "boss-password-1")
}

func TestSettingsFromTheEnvironment(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	url := fs.String("public-url", "", "")
	listen := fs.String("listen", ":8080", "")
	keep := fs.Int("backups-keep", 14, "")
	must(t, fs.Parse([]string{"-listen", ":9000"}))
	t.Setenv("TK_PUBLIC_URL", "https://t.example")
	t.Setenv("TK_LISTEN", ":1") // the command line wins
	t.Setenv("TK_BACKUPS_KEEP", "3")
	t.Setenv("TK_EMPTY_BOOL", "") // empty lines in .env mean "not set"
	fs.Bool("empty-bool", false, "")
	must(t, envFlags(fs, "TK_"))
	if *url != "https://t.example" || *listen != ":9000" || *keep != 3 {
		t.Fatalf("got %q %q %d", *url, *listen, *keep)
	}
	t.Setenv("TK_BACKUPS_KEEP", "many")
	fresh := flag.NewFlagSet("t2", flag.ContinueOnError)
	fresh.Int("backups-keep", 14, "")
	if err := envFlags(fresh, "TK_"); err == nil {
		t.Fatal("a bad number was accepted")
	}
}

func TestBackupsAreDailyAndRotate(t *testing.T) {
	_, store := setup(t)
	dir := t.TempDir()
	day := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		p, err := backupOnce(store, dir, 3, day.AddDate(0, 0, i))
		must(t, err)
		if p == "" {
			t.Fatalf("day %d: no backup written", i)
		}
	}
	if p, _ := backupOnce(store, dir, 3, day.AddDate(0, 0, 4)); p != "" {
		t.Fatal("a second backup on the same day")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "trailkeep-*.db"))
	if len(files) != 3 || !strings.HasSuffix(files[0], "2026-12-03.db") {
		t.Fatalf("kept %v, want the newest 3", files)
	}
	// a backup opens as a normal database with the same key
	copy, err := OpenStore(files[2], testSealer(t))
	must(t, err)
	if u, err := copy.UserByName("alice"); err != nil || u.DisplayName != "Alice" {
		t.Fatalf("backup unreadable: %v %v", u, err)
	}
	_ = os.Remove
}
