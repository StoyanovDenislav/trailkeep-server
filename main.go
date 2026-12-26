// Trailkeep server. Copyright (C) 2026 Denislav Stoyanov.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the
// GNU Affero General Public License as published by the Free Software Foundation, version 3.
// It is distributed WITHOUT ANY WARRANTY; see the LICENSE file for details.

// Trailkeep server: accounts, groups, sign-in and encrypted location storage for OwnTracks-compatible apps.
//
//	trailkeep serve [-listen :8080] [-db trailkeep.db] [-key-file trailkeep.key] [-web ../frontend/dist]
//	trailkeep user add <username> [-name "Full Name"] [-admin]   (asks for the password)
//	trailkeep user passwd <username>
//	trailkeep group add <name>
//	trailkeep group join <group> <username>
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
)

// version is set at build time (-ldflags "-X main.version=1.2.3"); "dev" for local builds.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "user", "group":
		admin(os.Args[1:])
	case "healthcheck":
		healthcheck(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  trailkeep serve [-listen :8080] [-db trailkeep.db] [-key-file trailkeep.key] [-web dir]
  trailkeep user add <username> [-name "Full Name"] [-admin]
  trailkeep user passwd <username>
  trailkeep user app-password <username> [-label "Pixel"]   (prints a random one, or reads one when piped)
  trailkeep user reset-2fa <username>
  trailkeep group add <name>
  trailkeep group join <group> <username>
every command takes -db (default trailkeep.db)`)
	os.Exit(2)
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "address to listen on")
	keyFile := fs.String("key-file", "trailkeep.key", "encryption key for stored locations; created if missing. Keep it off the database's disk and back it up: without it the history is unreadable")
	dbPath := fs.String("db", "trailkeep.db", "SQLite database file")
	web := fs.String("web", "", "built frontend to serve (frontend/dist); empty serves the API only")
	secure := fs.Bool("secure-cookies", false, "mark cookies Secure (when HTTPS is done by a proxy in front)")
	publicURL := fs.String("public-url", "", "address people use to reach this server, for invite links (e.g. https://trailkeep.example)")
	ntfyURL := fs.String("ntfy-url", "", "self-hosted ntfy server for SOS push alerts, e.g. http://localhost:8090 (empty: no push)")
	ntfyToken := fs.String("ntfy-token", "", "ntfy access token, if your ntfy server requires one")
	skip2FA := fs.Bool("insecure-skip-2fa", false, "sign in to the web without the authenticator code (local testing only)")
	tlsCert := fs.String("tls-cert", "", "certificate file: serve HTTPS only (with -tls-key)")
	tlsKey := fs.String("tls-key", "", "private key file for -tls-cert")
	domain := fs.String("domain", "", "public domain name: get and renew a Let's Encrypt certificate automatically and serve HTTPS on :443 (HTTP :80 redirects). Needs ports 80 and 443 reachable from the internet")
	certDir := fs.String("cert-dir", "certs", "where Let's Encrypt certificates are kept (with -domain)")
	acmeEmail := fs.String("acme-email", "", "optional email for Let's Encrypt expiry notices (with -domain)")
	backupDir := fs.String("backup-dir", "", "daily database backups go here (empty: a backups folder next to the database; \"off\" disables)")
	backupsKeep := fs.Int("backups-keep", 14, "how many daily backups to keep")
	webAllow := fs.String("web-allow", "", "only these networks may use the web app, e.g. \"192.168.0.0/24, 10.8.0.0/24\" (empty: everyone). Phones keep working from anywhere")
	silenceAlert := fs.Duration("silence-alert", 3*time.Hour, "tell people when one of their phones hasn't reported for this long (0 disables; needs -ntfy-url)")
	behindProxy := fs.Bool("behind-proxy", false, "a reverse proxy does HTTPS: trust its X-Forwarded-For and mark cookies Secure")
	fs.Parse(args)
	if err := envFlags(fs, "TRAILKEEP_"); err != nil {
		log.Fatalf("settings: %v", err)
	}
	trustForwarded = *behindProxy
	if *domain != "" && *publicURL == "" {
		*publicURL = "https://" + *domain
	}

	sealer, err := LoadOrCreateKey(*keyFile)
	if err != nil {
		log.Fatalf("encryption key: %v", err)
	}
	store, err := OpenStore(*dbPath, sealer)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	useTLS := *tlsCert != "" || *tlsKey != ""
	if useTLS && (*tlsCert == "" || *tlsKey == "") {
		log.Fatal("-tls-cert and -tls-key go together")
	}
	s := &Server{
		store:         store,
		sealer:        sealer,
		events:        NewEvents(),
		webDir:        *web,
		secureCookies: *secure || useTLS || *domain != "" || *behindProxy,
		publicURL:     *publicURL,
		skip2FA:       *skip2FA,
		alerter:       &Alerter{ntfyURL: *ntfyURL, ntfyToken: *ntfyToken, webURL: *publicURL, client: &http.Client{Timeout: 10 * time.Second}},
	}
	if s.webAllow, err = parseNets(*webAllow); err != nil {
		log.Fatalf("-web-allow: %v", err)
	}
	if len(s.webAllow) > 0 {
		log.Printf("web app limited to %s; phones work from anywhere", *webAllow)
	}
	if *skip2FA {
		log.Print("WARNING: two-step sign-in is OFF (-insecure-skip-2fa). Local testing only.")
	}
	if n, err := store.UserCount(); err == nil && n == 0 {
		s.setup.token = randomToken(16)
		base := strings.TrimRight(*publicURL, "/")
		if base == "" {
			base = "http://localhost" + *listen
		}
		log.Printf("FIRST RUN: no accounts yet. Create the admin account here (works once):\n\n    %s/setup/%s\n", base, s.setup.token)
	}
	if *backupDir != "off" {
		dir := *backupDir
		if dir == "" {
			dir = filepath.Join(filepath.Dir(*dbPath), "backups")
		}
		go runBackups(store, dir, *backupsKeep)
	}
	if *silenceAlert > 0 && *ntfyURL != "" {
		go s.watchSilence(*silenceAlert)
	}
	handler := s.Routes()
	if useTLS || *domain != "" {
		handler = hsts(handler)
	}
	if *domain != "" {
		serveAutocert(handler, *domain, *certDir, *acmeEmail)
		return
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if useTLS {
		log.Printf("Trailkeep server on https://%s", *listen)
		log.Fatal(srv.ListenAndServeTLS(*tlsCert, *tlsKey))
	}
	log.Printf("Trailkeep %s on http://%s (no HTTPS: local testing only)", version, *listen)
	log.Fatal(srv.ListenAndServe())
}

// hsts tells browsers to use HTTPS for this host from now on.
func hsts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

func admin(args []string) {
	if len(args) < 3 {
		usage()
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	dbPath := fs.String("db", "trailkeep.db", "SQLite database file")
	name := fs.String("name", "", "display name")
	isAdmin := fs.Bool("admin", false, "can manage groups and invites")
	allowWeak := fs.Bool("allow-weak", false, "accept a short password (local testing only)")
	label := fs.String("label", "Phone", "name of the phone, for app passwords")
	keyFile := fs.String("key-file", "trailkeep.key", "the server's encryption key file")
	// flags may come after the positional arguments: split them out
	var pos []string
	rest := args[2:]
	for len(rest) > 0 {
		fs.Parse(rest)
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	// Names are stored encrypted, so the CLI needs the same key file as the server
	if _, err := os.Stat(*keyFile); err != nil {
		if _, dbErr := os.Stat(*dbPath); dbErr == nil {
			log.Fatalf("key file %s not found. Pass the server's key with -key-file: without it, names can't be stored or read.", *keyFile)
		}
	}
	sealer, err := LoadOrCreateKey(*keyFile)
	if err != nil {
		log.Fatalf("key file: %v", err)
	}
	store, err := OpenStore(*dbPath, sealer)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	need := func(n int) {
		if len(pos) != n {
			usage()
		}
	}
	switch args[0] + " " + args[1] {
	case "user add":
		need(1)
		add := store.AddUser
		if *allowWeak {
			fmt.Fprintln(os.Stderr, "Warning: weak password allowed. Use this for local testing only.")
			add = store.AddWeakUser
		}
		u, err := add(pos[0], *name, readPassword(), *isAdmin)
		check(err)
		fmt.Printf("Added %s (%s).\n", u.Username, u.DisplayName)
	case "user passwd":
		need(1)
		check(store.SetPassword(pos[0], readPassword()))
		fmt.Println("Password changed.")
	case "user app-password":
		need(1)
		u, err := store.UserByName(pos[0])
		check(err)
		if term.IsTerminal(int(os.Stdin.Fd())) {
			_, pw, err := store.NewAppPassword(u, *label)
			check(err)
			fmt.Printf("App password for %s: %s\n", u.Username, pw)
		} else {
			_, err := store.AddAppPassword(u, *label, readPassword())
			check(err)
			fmt.Printf("Added an app password for %s.\n", u.Username)
		}
	case "user reset-2fa":
		need(1)
		check(store.ResetTOTP(pos[0]))
		fmt.Println("Two-step sign-in reset; they set it up again at their next sign-in.")
	case "group add":
		need(1)
		check(store.AddGroup(pos[0]))
		fmt.Printf("Added group %s.\n", pos[0])
	case "group join":
		need(2)
		check(store.Join(pos[0], pos[1]))
		fmt.Printf("%s is now in %s.\n", pos[1], pos[0])
	default:
		usage()
	}
}

// readPassword asks twice on a terminal; reads one line when piped (for scripts).
func readPassword() string {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimRight(line, "\r\n")
	}
	fmt.Fprint(os.Stderr, "Password (10+ characters): ")
	a, _ := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprint(os.Stderr, "\nAgain: ")
	b, _ := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if string(a) != string(b) {
		log.Fatal("The passwords don't match.")
	}
	return string(a)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
