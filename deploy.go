package main

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

// ---- settings from the environment (Docker) ----

// envFlags fills every flag not given on the command line from TRAILKEEP_<NAME>, so
// -public-url can also be set as TRAILKEEP_PUBLIC_URL in docker-compose.yml.
func envFlags(fs *flag.FlagSet, prefix string) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var errs []error
	fs.VisitAll(func(f *flag.Flag) {
		if given[f.Name] {
			return
		}
		env := prefix + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := os.LookupEnv(env); ok && v != "" { // empty = not set (as in .env.example)
			if err := fs.Set(f.Name, v); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", env, err))
			}
		}
	})
	return errors.Join(errs...)
}

// ---- first-run setup ----

// setupState holds the one-time code that lets the first visitor create the admin account,
// printed in the log at start while the server has no accounts. Whoever reaches a fresh
// server without the code can't claim it.
type setupState struct {
	mu    sync.Mutex
	token string
}

func (s *Server) handleSetupCheck(w http.ResponseWriter, r *http.Request) {
	s.setup.mu.Lock()
	ok := s.setup.token != "" && subtle.ConstantTimeCompare([]byte(r.PathValue("token")), []byte(s.setup.token)) == 1
	s.setup.mu.Unlock()
	if !ok {
		http.Error(w, "This setup link is wrong or was already used. If the server is set up, sign in instead.", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var in struct{ Token, Username, Name, Password string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		http.Error(w, "Send a username, a name and a password.", http.StatusBadRequest)
		return
	}
	s.setup.mu.Lock()
	defer s.setup.mu.Unlock()
	if s.setup.token == "" || subtle.ConstantTimeCompare([]byte(in.Token), []byte(s.setup.token)) != 1 {
		http.Error(w, "This setup link is wrong or was already used. If the server is set up, sign in instead.", http.StatusNotFound)
		return
	}
	if n, _ := s.store.UserCount(); n > 0 {
		s.setup.token = ""
		http.Error(w, "This server already has accounts. Sign in instead.", http.StatusConflict)
		return
	}
	u, err := s.store.AddUser(in.Username, in.Name, in.Password, true)
	switch {
	case errors.Is(err, ErrBadName), errors.Is(err, ErrShortPass), errors.Is(err, ErrBadDisplayName):
		http.Error(w, sentence(err), http.StatusBadRequest)
		return
	case err != nil:
		http.Error(w, "Could not create the account. Try again.", http.StatusInternalServerError)
		return
	}
	s.setup.token = "" // works once
	log.Printf("setup: admin account %q created; the setup link no longer works", u.Username)
	writeJSON(w, u)
}

// ---- health ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.store.db.PingContext(r.Context()); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(w, "ok")
}

// healthcheck is the container's HEALTHCHECK: exit 0 when the server answers.
func healthcheck(args []string) {
	url := "http://127.0.0.1:80/healthz"
	if len(args) > 0 {
		url = args[0]
	}
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(url)
	if err != nil || resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
}

// ---- backups ----

// runBackups writes a copy of the database once a day (trailkeep-YYYY-MM-DD.db) and keeps the
// newest `keep`. The copies hold sealed data like the database itself: the key file is NOT in
// them, so back it up separately.
func runBackups(store *Store, dir string, keep int) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("backups: %v (backups are OFF)", err)
		return
	}
	for {
		if path, err := backupOnce(store, dir, keep, time.Now()); err != nil {
			log.Printf("backups: %v", err)
		} else if path != "" {
			log.Printf("backups: wrote %s", path)
		}
		time.Sleep(time.Hour) // checks hourly, writes when the day changes
	}
}

func backupOnce(store *Store, dir string, keep int, now time.Time) (string, error) {
	path := filepath.Join(dir, "trailkeep-"+now.Format("2006-01-02")+".db")
	if _, err := os.Stat(path); err == nil {
		return "", nil // today's is done
	}
	tmp := path + ".partial"
	os.Remove(tmp)
	if _, err := store.db.Exec(`VACUUM INTO ?`, tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "trailkeep-*.db"))
	sort.Strings(old) // date names sort oldest first
	for len(old) > keep {
		os.Remove(old[0])
		old = old[1:]
	}
	return path, nil
}

// ---- Let's Encrypt ----

// serveAutocert serves HTTPS on :443 with certificates from Let's Encrypt, fetched on first use
// and renewed automatically. :80 answers the Let's Encrypt challenge, /healthz, and redirects
// everything else to HTTPS.
func serveAutocert(handler http.Handler, domain, certDir, email string) {
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domain),
		Cache:      autocert.DirCache(certDir),
		Email:      email,
	}
	plain := http.NewServeMux()
	plain.Handle("GET /healthz", handler)
	plain.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+domain+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	go func() {
		srv := &http.Server{Addr: ":80", Handler: m.HTTPHandler(plain), ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}()
	tlsConf := m.TLSConfig()
	tlsConf.MinVersion = tls.VersionTLS12
	srv := &http.Server{Addr: ":443", Handler: handler, TLSConfig: tlsConf, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("Trailkeep server on https://%s (Let's Encrypt certificate is fetched on the first visit)", domain)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
