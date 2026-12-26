package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// Store holds accounts, groups and web sessions. Locations stay in the recorder.
type Store struct {
	db     *sql.DB
	sealer *Sealer // names, group names, alert topics (locations and two-step secrets take it explicitly)
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS memberships (
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, user_id)
);
-- Locations: whose and which day in clear (needed to find records), everything else, the exact
-- time included, AES-256-GCM sealed. tst holds the UTC day number (unix time / 86400).
CREATE TABLE IF NOT EXISTS locations (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device TEXT NOT NULL,
  tst INTEGER NOT NULL,
  data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS locations_by_owner_time ON locations (user_id, device, tst);
-- tst is unused (0): the time is inside the sealed data
CREATE TABLE IF NOT EXISTS last_locations (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device TEXT NOT NULL,
  tst INTEGER NOT NULL,
  data BLOB NOT NULL,
  PRIMARY KEY (user_id, device)
);
CREATE TABLE IF NOT EXISTS invites (
  code_hash TEXT PRIMARY KEY, -- SHA-256 of the code in the link
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  used_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  used_at INTEGER
);
-- Phones sign in with their own random app password, never the web password
CREATE TABLE IF NOT EXISTS app_passwords (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  device TEXT, -- the device name this phone last published as, so revoking it can take it off the map
  silence_alerted INTEGER NOT NULL DEFAULT 0 -- 1 once the owner was told this phone went quiet
);
CREATE TABLE IF NOT EXISTS sos (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  started_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, -- SHA-256 of the cookie value: a copied database can't be used to sign in
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
`

type User struct {
	ID          int64  `json:"-"`
	Username    string `json:"username"`
	DisplayName string `json:"name"`
	IsAdmin     bool   `json:"admin"`
	MustChange  bool   `json:"-"` // the admin set the password: choose your own at the next web sign-in
	AppPassword int64  `json:"-"` // id of the app password used to sign in (phones only)
}

var (
	ErrNotFound       = errors.New("not found")
	ErrBadLogin       = errors.New("wrong username or password")
	ErrBadName        = errors.New("usernames use lowercase letters, digits, - and _ (2 to 32 characters)")
	ErrShortPass      = errors.New("passwords need at least 10 characters")
	ErrBadDisplayName = errors.New("names need 1 to 60 characters, without line breaks")
	sessionMaxAge     = 30 * 24 * time.Hour
)

func OpenStore(path string, sealer *Sealer) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	// Columns added after the first release: add them to existing databases
	for _, col := range []string{"totp_secret BLOB", "totp_pending BLOB", "totp_last_step INTEGER NOT NULL DEFAULT 0", "alert_topic TEXT", "must_change_password INTEGER NOT NULL DEFAULT 0"} {
		name := strings.Fields(col)[0]
		var n int
		db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = ?`, name).Scan(&n)
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE users ADD COLUMN ` + col); err != nil {
				return nil, err
			}
		}
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('groups') WHERE name = 'name_sealed'`).Scan(&n)
	if n == 0 {
		if _, err := db.Exec(`ALTER TABLE groups ADD COLUMN name_sealed BLOB`); err != nil {
			return nil, err
		}
	}
	for _, col := range []string{"device TEXT", "silence_alerted INTEGER NOT NULL DEFAULT 0"} {
		db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('app_passwords') WHERE name = ?`, strings.Fields(col)[0]).Scan(&n)
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE app_passwords ADD COLUMN ` + col); err != nil {
				return nil, err
			}
		}
	}
	s := &Store{db: db, sealer: sealer}
	if err := s.sealOldValues(); err != nil {
		return nil, fmt.Errorf("encrypt existing names and times: %w", err)
	}
	return s, nil
}

// sealOldValues encrypts what databases from before this version kept in clear: display names,
// group names, alert topics, and exact location times. Runs at every start; does nothing once done.
func (s *Store) sealOldValues() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	type kv struct {
		id          int64
		user, value string
	}
	collect := func(q string) ([]kv, error) {
		rows, err := tx.Query(q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []kv
		for rows.Next() {
			var r kv
			if err := rows.Scan(&r.id, &r.user, &r.value); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
	names, err := collect(`SELECT id, username, display_name FROM users WHERE typeof(display_name) = 'text'`)
	if err != nil {
		return err
	}
	for _, r := range names {
		if _, err := tx.Exec(`UPDATE users SET display_name = ? WHERE id = ?`, s.sealName(r.user, r.value), r.id); err != nil {
			return err
		}
	}
	topics, err := collect(`SELECT id, username, alert_topic FROM users WHERE typeof(alert_topic) = 'text'`)
	if err != nil {
		return err
	}
	for _, r := range topics {
		if _, err := tx.Exec(`UPDATE users SET alert_topic = ? WHERE id = ?`, s.sealer.Seal([]byte(r.value), "alert/"+r.user), r.id); err != nil {
			return err
		}
	}
	steps, err := collect(`SELECT id, username, totp_last_step FROM users WHERE typeof(totp_last_step) = 'integer' AND totp_last_step != 0`)
	if err != nil {
		return err
	}
	for _, r := range steps {
		step, _ := strconv.ParseInt(r.value, 10, 64)
		if _, err := tx.Exec(`UPDATE users SET totp_last_step = ? WHERE id = ?`, s.sealStep(r.user, step), r.id); err != nil {
			return err
		}
	}
	groups, err := collect(`SELECT id, '', name FROM groups WHERE name_sealed IS NULL`)
	if err != nil {
		return err
	}
	for _, r := range groups {
		key := s.sealer.Lookup(r.value)
		if _, err := tx.Exec(`UPDATE groups SET name = ?, name_sealed = ? WHERE id = ?`, key, s.sealer.Seal([]byte(r.value), "group/"+key), r.id); err != nil {
			return err
		}
	}
	// Exact times become day numbers (a real unix time is far above any day number)
	if _, err := tx.Exec(`UPDATE locations SET tst = tst / 86400 WHERE tst > 10000000`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE last_locations SET tst = 0 WHERE tst != 0`); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- sealed names ----

func (s *Store) sealName(username, name string) []byte {
	return s.sealer.Seal([]byte(name), "name/"+username)
}

// openName decrypts a display name; on failure (wrong key file) it falls back to the username.
func (s *Store) openName(username string, blob []byte) string {
	plain, err := s.sealer.Open(blob, "name/"+username)
	if err != nil {
		log.Printf("display name of %s: %v (wrong key file?)", username, err)
		return username
	}
	return string(plain)
}

func (s *Store) openGroupName(key string, blob []byte) string {
	plain, err := s.sealer.Open(blob, "group/"+key)
	if err != nil {
		log.Printf("group name: %v (wrong key file?)", err)
		return "?"
	}
	return string(plain)
}

// scanUser reads id, username, sealed display name, is_admin (+ extra columns) into a User.
func (s *Store) scanUser(scan func(...any) error, extra ...any) (*User, error) {
	var u User
	var name []byte
	if err := scan(append([]any{&u.ID, &u.Username, &name, &u.IsAdmin}, extra...)...); err != nil {
		return nil, err
	}
	u.DisplayName = s.openName(u.Username, name)
	return &u, nil
}

// Usernames end up in recorder topics (owntracks/<user>/<device>) and file paths: keep them plain.
func validUsername(u string) bool {
	if len(u) < 2 || len(u) > 32 {
		return false
	}
	for _, c := range u {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Store) AddUser(username, displayName, password string, admin bool) (*User, error) {
	return s.addUser(username, displayName, password, admin, false)
}

// AddWeakUser skips the password length rule. Local testing only (trailkeep user add -allow-weak).
func (s *Store) AddWeakUser(username, displayName, password string, admin bool) (*User, error) {
	return s.addUser(username, displayName, password, admin, true)
}

func (s *Store) addUser(username, displayName, password string, admin, allowWeak bool) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if !validUsername(username) {
		return nil, ErrBadName
	}
	if len(password) < 10 && !(allowWeak && password != "") {
		return nil, ErrShortPass
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	if displayName == "" {
		displayName = username
	}
	displayName, ok := cleanName(displayName)
	if !ok {
		return nil, ErrBadDisplayName
	}
	res, err := s.db.Exec(`INSERT INTO users (username, display_name, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?, ?)`,
		username, s.sealName(username, displayName), string(hash), admin, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Username: username, DisplayName: displayName, IsAdmin: admin}, nil
}

func (s *Store) UserCount() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) SetPassword(username, password string) error {
	if len(password) < 10 {
		return ErrShortPass
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE users SET password_hash = ?, must_change_password = 0 WHERE username = ?`, string(hash), username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetTemporaryPassword is SetPassword by an admin: the person must choose their own at the next web sign-in.
func (s *Store) SetTemporaryPassword(username, password string) error {
	if err := s.SetPassword(username, password); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE users SET must_change_password = 1 WHERE username = ?`, username)
	return err
}

// dummyHash keeps the timing of "no such user" equal to "wrong password".
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("trailkeep-timing-equaliser"), bcrypt.DefaultCost)

func (s *Store) CheckPassword(username, password string) (*User, error) {
	var hash string
	var mustChange bool
	u, err := s.scanUser(s.db.QueryRow(`SELECT id, username, display_name, is_admin, must_change_password, password_hash FROM users WHERE username = ?`,
		strings.ToLower(username)).Scan, &mustChange, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return nil, ErrBadLogin
	}
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return nil, ErrBadLogin
	}
	u.MustChange = mustChange
	return u, nil
}

func (s *Store) AddGroup(name string) error {
	_, err := s.CreateGroup(name)
	return err
}

var ErrAdminNotTracked = errors.New("admin accounts manage the server and are not shared on the map; use a personal account")

func (s *Store) isAdmin(username string) bool {
	var a int
	s.db.QueryRow(`SELECT is_admin FROM users WHERE username = ?`, username).Scan(&a)
	return a == 1
}

func (s *Store) Join(group, username string) error {
	if s.isAdmin(username) {
		return ErrAdminNotTracked
	}
	res, err := s.db.Exec(`INSERT OR IGNORE INTO memberships (group_id, user_id)
		SELECT g.id, u.id FROM groups g, users u WHERE g.name = ? AND u.username = ?`, s.sealer.Lookup(strings.TrimSpace(group)), username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		s.db.QueryRow(`SELECT COUNT(*) FROM memberships m JOIN groups g ON g.id = m.group_id JOIN users u ON u.id = m.user_id
			WHERE g.name = ? AND u.username = ?`, s.sealer.Lookup(strings.TrimSpace(group)), username).Scan(&exists)
		if exists == 0 {
			return ErrNotFound
		}
	}
	return nil
}

// Circle returns the usernames this user may see: themself plus everyone sharing a group.
func (s *Store) Circle(userID int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT u.username FROM users u
		WHERE u.is_admin = 0 AND (u.id = ?1 OR u.id IN (
		  SELECT m2.user_id FROM memberships m1 JOIN memberships m2 ON m1.group_id = m2.group_id WHERE m1.user_id = ?1))
		ORDER BY u.username`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS random source failing is not recoverable
	}
	return hex.EncodeToString(b)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewSession returns the cookie value; only its hash is stored.
func (s *Store) NewSession(userID int64) (string, error) {
	token := randomToken(32)
	_, err := s.db.Exec(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`,
		hashToken(token), userID, time.Now().Add(sessionMaxAge).Unix())
	return token, err
}

func (s *Store) SessionUser(token string) (*User, error) {
	u, err := s.scanUser(s.db.QueryRow(`SELECT u.id, u.username, u.display_name, u.is_admin FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.expires_at > ?`, hashToken(token), time.Now().Unix()).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ? OR expires_at <= ?`, hashToken(token), time.Now().Unix())
	return err
}

type Group struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (s *Store) Groups(userID int64) ([]Group, error) {
	rows, err := s.db.Query(`SELECT g.id, g.name, g.name_sealed FROM groups g JOIN memberships m ON m.group_id = g.id
		WHERE m.user_id = ? ORDER BY g.id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		var g Group
		var key string
		var blob []byte
		if err := rows.Scan(&g.ID, &key, &blob); err != nil {
			return nil, err
		}
		g.Name = s.openGroupName(key, blob)
		out = append(out, g)
	}
	return out, rows.Err()
}

const inviteMaxAge = 7 * 24 * time.Hour

var (
	ErrNotMember  = errors.New("you can only invite people to groups you are in")
	ErrInviteGone = errors.New("this invite has expired or was already used. Ask for a new one")
	ErrNameTaken  = errors.New("that username is taken. Try another")
)

// NewInvite returns the one-time code for the link; only its hash is stored.
func (s *Store) NewInvite(groupID, byUserID int64) (string, time.Time, error) {
	var member int
	s.db.QueryRow(`SELECT COUNT(*) FROM memberships WHERE group_id = ? AND user_id = ?`, groupID, byUserID).Scan(&member)
	if member == 0 {
		return "", time.Time{}, ErrNotMember
	}
	code := randomToken(16)
	expires := time.Now().Add(inviteMaxAge)
	_, err := s.db.Exec(`INSERT INTO invites (code_hash, group_id, created_by, expires_at) VALUES (?, ?, ?, ?)`,
		hashToken(code), groupID, byUserID, expires.Unix())
	return code, expires, err
}

type InviteInfo struct {
	Group     string `json:"group"`
	InvitedBy string `json:"invitedBy"`
	ExpiresAt int64  `json:"expiresAt"`
}

func (s *Store) Invite(code string) (*InviteInfo, error) {
	var i InviteInfo
	var key, by string
	var groupBlob, nameBlob []byte
	err := s.db.QueryRow(`SELECT g.name, g.name_sealed, u.username, u.display_name, i.expires_at FROM invites i
		JOIN groups g ON g.id = i.group_id JOIN users u ON u.id = i.created_by
		WHERE i.code_hash = ? AND i.used_at IS NULL AND i.expires_at > ?`, hashToken(code), time.Now().Unix()).
		Scan(&key, &groupBlob, &by, &nameBlob, &i.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteGone
	}
	if err != nil {
		return nil, err
	}
	i.Group, i.InvitedBy = s.openGroupName(key, groupBlob), s.openName(by, nameBlob)
	return &i, nil
}

// AcceptInvite creates the account and joins the group in one transaction; a code works once.
// JoinWithInvite adds an existing account to the invite's group (a friend scanned the QR in the app).
func (s *Store) JoinWithInvite(code string, user *User) (*Group, error) {
	if user.IsAdmin {
		return nil, ErrAdminNotTracked
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var g Group
	var key string
	var blob []byte
	err = tx.QueryRow(`SELECT g.id, g.name, g.name_sealed FROM invites i JOIN groups g ON g.id = i.group_id
		WHERE i.code_hash = ? AND i.used_at IS NULL AND i.expires_at > ?`, hashToken(code), time.Now().Unix()).Scan(&g.ID, &key, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteGone
	}
	if err != nil {
		return nil, err
	}
	g.Name = s.openGroupName(key, blob)
	if _, err := tx.Exec(`INSERT OR IGNORE INTO memberships (group_id, user_id) VALUES (?, ?)`, g.ID, user.ID); err != nil {
		return nil, err
	}
	res, err := tx.Exec(`UPDATE invites SET used_by = ?, used_at = ? WHERE code_hash = ? AND used_at IS NULL`,
		user.ID, time.Now().Unix(), hashToken(code))
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrInviteGone
	}
	return &g, tx.Commit()
}

func (s *Store) AcceptInvite(code, username, displayName, password string) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if !validUsername(username) {
		return nil, ErrBadName
	}
	if len(password) < 10 {
		return nil, ErrShortPass
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	if displayName = strings.TrimSpace(displayName); displayName == "" {
		displayName = username
	}
	displayName, ok := cleanName(displayName)
	if !ok {
		return nil, ErrBadDisplayName
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var groupID int64
	err = tx.QueryRow(`SELECT group_id FROM invites WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`,
		hashToken(code), time.Now().Unix()).Scan(&groupID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteGone
	}
	if err != nil {
		return nil, err
	}
	var taken int
	tx.QueryRow(`SELECT COUNT(*) FROM users WHERE username = ?`, username).Scan(&taken)
	if taken > 0 {
		return nil, ErrNameTaken
	}
	res, err := tx.Exec(`INSERT INTO users (username, display_name, password_hash, is_admin, created_at) VALUES (?, ?, ?, 0, ?)`,
		username, s.sealName(username, displayName), string(hash), time.Now().Unix())
	if err != nil {
		return nil, err
	}
	userID, _ := res.LastInsertId()
	if _, err := tx.Exec(`INSERT INTO memberships (group_id, user_id) VALUES (?, ?)`, groupID, userID); err != nil {
		return nil, err
	}
	res, err = tx.Exec(`UPDATE invites SET used_by = ?, used_at = ? WHERE code_hash = ? AND used_at IS NULL`,
		userID, time.Now().Unix(), hashToken(code))
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrInviteGone // someone else used it a moment ago
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &User{ID: userID, Username: username, DisplayName: displayName}, nil
}

// ---- locations (sealed) ----

func owner(username, device string) string { return username + "/" + device }

// AddLocation stores one location message (the phone's JSON) and makes it the device's latest
// when it is newer than what we have.
func (s *Store) AddLocation(sealer *Sealer, user *User, device string, tst int64, msg []byte) error {
	sealed := sealer.Seal(msg, owner(user.Username, device))
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO locations (user_id, device, tst, data) VALUES (?, ?, ?, ?)`, user.ID, device, tst/86400, sealed); err != nil {
		return err
	}
	// Latest wins: the stored latest's time is sealed, so open it to compare
	var prev []byte
	err = tx.QueryRow(`SELECT data FROM last_locations WHERE user_id = ? AND device = ?`, user.ID, device).Scan(&prev)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		if old, err := openLocation(sealer, user.Username, device, prev); err == nil && int64(num(old["tst"])) > tst {
			return tx.Commit() // an older fix arriving late: history only
		}
	}
	if _, err := tx.Exec(`INSERT INTO last_locations (user_id, device, tst, data) VALUES (?, ?, 0, ?)
		ON CONFLICT (user_id, device) DO UPDATE SET data = excluded.data`, user.ID, device, sealed); err != nil {
		return err
	}
	return tx.Commit()
}

func num(v any) float64 {
	f, _ := v.(float64)
	return f
}

// LastLocations returns the latest location of every device of the given users, decrypted, in the
// shape the web map and apps use (recorder-compatible: username, device, topic, name + message fields).
func (s *Store) LastLocations(sealer *Sealer, usernames []string) ([]map[string]any, error) {
	if len(usernames) == 0 {
		return []map[string]any{}, nil
	}
	q := `SELECT u.username, u.display_name, l.device, l.data FROM last_locations l JOIN users u ON u.id = l.user_id
		WHERE u.username IN (?` + strings.Repeat(",?", len(usernames)-1) + `) ORDER BY u.username, l.device`
	args := make([]any, len(usernames))
	for i, u := range usernames {
		args[i] = u
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var username, device string
		var name, blob []byte
		if err := rows.Scan(&username, &name, &device, &blob); err != nil {
			return nil, err
		}
		loc, err := openLocation(sealer, username, device, blob)
		if err != nil {
			return nil, err
		}
		loc["name"] = s.openName(username, name)
		out = append(out, loc)
	}
	return out, rows.Err()
}

// History returns one device's locations with from <= tst <= to, oldest first.
func (s *Store) History(sealer *Sealer, username, device string, from, to int64) ([]map[string]any, error) {
	rows, err := s.db.Query(`SELECT l.data FROM locations l JOIN users u ON u.id = l.user_id
		WHERE u.username = ? AND l.device = ? AND l.tst BETWEEN ? AND ?`, username, device, from/86400, to/86400)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return nil, err
		}
		loc, err := openLocation(sealer, username, device, blob)
		if err != nil {
			return nil, err
		}
		if t := int64(num(loc["tst"])); t >= from && t <= to {
			out = append(out, loc)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return num(out[i]["tst"]) < num(out[j]["tst"]) })
	return out, rows.Err()
}

func openLocation(sealer *Sealer, username, device string, blob []byte) (map[string]any, error) {
	plain, err := sealer.Open(blob, owner(username, device))
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w (wrong key file?)", owner(username, device), err)
	}
	var loc map[string]any
	if err := json.Unmarshal(plain, &loc); err != nil {
		return nil, err
	}
	loc["username"], loc["device"], loc["topic"] = username, device, "owntracks/"+owner(username, device)
	return loc, nil
}

// ---- admin ----

type AdminUser struct {
	Username string  `json:"username"`
	Name     string  `json:"name"`
	Admin    bool    `json:"admin"`
	Groups   []Group `json:"groups"`
	LastSeen *int64  `json:"lastSeen"`
}

func (s *Store) AllUsers() ([]AdminUser, error) {
	rows, err := s.db.Query(`SELECT u.id, u.username, u.display_name, u.is_admin FROM users u`)
	if err != nil {
		return nil, err
	}
	type row struct {
		id int64
		u  AdminUser
	}
	var list []row
	for rows.Next() {
		u, err := s.scanUser(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, row{id: u.ID, u: AdminUser{Username: u.Username, Name: u.DisplayName, Admin: u.IsAdmin}})
	}
	rows.Close()
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].u.Admin != list[j].u.Admin {
			return list[i].u.Admin
		}
		return strings.ToLower(list[i].u.Name) < strings.ToLower(list[j].u.Name)
	})
	if s.sealer != nil {
		for i := range list {
			if last, err := s.LastLocations(s.sealer, []string{list[i].u.Username}); err == nil {
				for _, l := range last {
					if t := int64(num(l["tst"])); list[i].u.LastSeen == nil || t > *list[i].u.LastSeen {
						list[i].u.LastSeen = &t
					}
				}
			}
		}
	}
	out := make([]AdminUser, 0, len(list))
	for _, r := range list {
		g, err := s.Groups(r.id)
		if err != nil {
			return nil, err
		}
		r.u.Groups = g
		out = append(out, r.u)
	}
	return out, nil
}

// DeleteUser removes the account with its memberships, sessions and all location history.
func (s *Store) DeleteUser(username string) error {
	res, err := s.db.Exec(`DELETE FROM users WHERE username = ?`, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type GroupWithMembers struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Members []Member `json:"members"`
}

type Member struct {
	Username string `json:"username"`
	Name     string `json:"name"`
}

func (s *Store) AllGroups() ([]GroupWithMembers, error) {
	rows, err := s.db.Query(`SELECT g.id, g.name, g.name_sealed, u.username, u.display_name FROM groups g
		LEFT JOIN memberships m ON m.group_id = g.id LEFT JOIN users u ON u.id = m.user_id
		ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupWithMembers{}
	for rows.Next() {
		var id int64
		var key string
		var groupBlob, nameBlob []byte
		var un sql.NullString
		if err := rows.Scan(&id, &key, &groupBlob, &un, &nameBlob); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != id {
			out = append(out, GroupWithMembers{ID: id, Name: s.openGroupName(key, groupBlob), Members: []Member{}})
		}
		if un.Valid {
			g := &out[len(out)-1]
			g.Members = append(g.Members, Member{Username: un.String, Name: s.openName(un.String, nameBlob)})
		}
	}
	sortGroups(out)
	return out, rows.Err()
}

// sortGroups orders groups and their members by name (names are sealed, so the database can't).
func sortGroups(gs []GroupWithMembers) {
	lower := strings.ToLower
	sort.SliceStable(gs, func(i, j int) bool { return lower(gs[i].Name) < lower(gs[j].Name) })
	for _, g := range gs {
		sort.SliceStable(g.Members, func(i, j int) bool { return lower(g.Members[i].Name) < lower(g.Members[j].Name) })
	}
}

func (s *Store) CreateGroup(name string) (*Group, error) {
	name, ok := cleanName(name)
	if !ok {
		return nil, errors.New("group names need 1 to 60 characters, without line breaks")
	}
	key := s.sealer.Lookup(name)
	res, err := s.db.Exec(`INSERT INTO groups (name, name_sealed) VALUES (?, ?)`, key, s.sealer.Seal([]byte(name), "group/"+key))
	if err != nil {
		return nil, errors.New("a group with that name already exists")
	}
	id, _ := res.LastInsertId()
	return &Group{ID: id, Name: name}, nil
}

func (s *Store) DeleteGroup(id int64) error {
	res, err := s.db.Exec(`DELETE FROM groups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) groupName(id int64) (string, error) {
	var key string
	var blob []byte
	err := s.db.QueryRow(`SELECT name, name_sealed FROM groups WHERE id = ?`, id).Scan(&key, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return s.openGroupName(key, blob), nil
}

func (s *Store) AddMember(groupID int64, username string) error {
	name, err := s.groupName(groupID)
	if err != nil {
		return err
	}
	return s.Join(name, username)
}

func (s *Store) RemoveMember(groupID int64, username string) error {
	res, err := s.db.Exec(`DELETE FROM memberships WHERE group_id = ? AND user_id = (SELECT id FROM users WHERE username = ?)`, groupID, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// NewInviteAsAdmin: admins invite into any group without being members (they never are).
func (s *Store) NewInviteAsAdmin(groupID, adminID int64) (string, time.Time, error) {
	if _, err := s.groupName(groupID); err != nil {
		return "", time.Time{}, err
	}
	code := randomToken(16)
	expires := time.Now().Add(inviteMaxAge)
	_, err := s.db.Exec(`INSERT INTO invites (code_hash, group_id, created_by, expires_at) VALUES (?, ?, ?, ?)`,
		hashToken(code), groupID, adminID, expires.Unix())
	return code, expires, err
}

// ---- groups, member side ----

// MyGroups: the groups this person is in, each with its members (people only, never admins).
func (s *Store) MyGroups(userID int64) ([]GroupWithMembers, error) {
	rows, err := s.db.Query(`SELECT g.id, g.name, g.name_sealed, u.username, u.display_name FROM groups g
		JOIN memberships mine ON mine.group_id = g.id AND mine.user_id = ?
		JOIN memberships m ON m.group_id = g.id JOIN users u ON u.id = m.user_id AND u.is_admin = 0
		ORDER BY g.id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupWithMembers{}
	for rows.Next() {
		var id int64
		var key, un string
		var groupBlob, nameBlob []byte
		if err := rows.Scan(&id, &key, &groupBlob, &un, &nameBlob); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].ID != id {
			out = append(out, GroupWithMembers{ID: id, Name: s.openGroupName(key, groupBlob), Members: []Member{}})
		}
		g := &out[len(out)-1]
		g.Members = append(g.Members, Member{Username: un, Name: s.openName(un, nameBlob)})
	}
	sortGroups(out)
	return out, rows.Err()
}

// CreateOwnGroup: a person starts a group and is its first member.
func (s *Store) CreateOwnGroup(userID int64, name string) (*Group, error) {
	g, err := s.CreateGroup(name)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`INSERT INTO memberships (group_id, user_id) VALUES (?, ?)`, g.ID, userID); err != nil {
		return nil, err
	}
	return g, nil
}

// LeaveGroup removes the person from the group; a group left empty is deleted.
func (s *Store) LeaveGroup(userID, groupID int64) error {
	res, err := s.db.Exec(`DELETE FROM memberships WHERE group_id = ? AND user_id = ?`, groupID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.db.Exec(`DELETE FROM groups WHERE id = ? AND NOT EXISTS (SELECT 1 FROM memberships WHERE group_id = ?)`, groupID, groupID)
	return err
}

// ---- two-factor sign-in (web only) ----

type TOTPState struct {
	Secret   string // "" when not enrolled
	Pending  string // secret shown during enrollment, not yet confirmed
	LastStep int64
}

func (s *Store) TOTP(sealer *Sealer, user *User) (*TOTPState, error) {
	var secret, pending []byte
	var last any
	var st TOTPState
	if err := s.db.QueryRow(`SELECT totp_secret, totp_pending, totp_last_step FROM users WHERE id = ?`, user.ID).
		Scan(&secret, &pending, &last); err != nil {
		return nil, err
	}
	switch v := last.(type) {
	case int64: // 0 (never used) or a value from before it was sealed
		st.LastStep = v
	case []byte:
		plain, err := sealer.Open(v, "totpstep/"+user.Username)
		if err != nil {
			return nil, err
		}
		if st.LastStep, err = strconv.ParseInt(string(plain), 10, 64); err != nil {
			return nil, err
		}
	}
	for _, f := range []struct {
		blob []byte
		dst  *string
	}{{secret, &st.Secret}, {pending, &st.Pending}} {
		if len(f.blob) > 0 {
			plain, err := sealer.Open(f.blob, "totp/"+user.Username)
			if err != nil {
				return nil, err
			}
			*f.dst = string(plain)
		}
	}
	return &st, nil
}

func (s *Store) SetTOTPPending(sealer *Sealer, user *User, secret string) error {
	_, err := s.db.Exec(`UPDATE users SET totp_pending = ? WHERE id = ?`, sealer.Seal([]byte(secret), "totp/"+user.Username), user.ID)
	return err
}

// ConfirmTOTP turns the pending secret into the real one (enrollment done).
func (s *Store) ConfirmTOTP(user *User, step int64) error {
	_, err := s.db.Exec(`UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = ?`, s.sealStep(user.Username, step), user.ID)
	return err
}

func (s *Store) UseTOTPStep(user *User, step int64) error {
	_, err := s.db.Exec(`UPDATE users SET totp_last_step = ? WHERE id = ?`, s.sealStep(user.Username, step), user.ID)
	return err
}

// sealStep hides the last 2FA step: in plain text it reveals the time of the last sign-in.
func (s *Store) sealStep(username string, step int64) []byte {
	return s.sealer.Seal([]byte(strconv.FormatInt(step, 10)), "totpstep/"+username)
}

// ResetTOTP: for a lost authenticator; the person enrolls again at their next sign-in.
func (s *Store) ResetTOTP(username string) error {
	res, err := s.db.Exec(`UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0 WHERE username = ?`, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- app passwords (phones) ----

type AppPassword struct {
	ID         int64  `json:"id"`
	Label      string `json:"label"`
	CreatedAt  int64  `json:"createdAt"`
	LastUsedAt *int64 `json:"lastUsedAt"`
}

// NewAppPassword creates a random app password and returns it; only its hash is stored.
func (s *Store) NewAppPassword(user *User, label string) (int64, string, error) {
	password := randomToken(16) // 128 bits; the phone stores it, nobody types it
	id, err := s.AddAppPassword(user, label, password)
	return id, password, err
}

// AddAppPassword stores a given password (CLI and tests; dev setups use known ones).
func (s *Store) AddAppPassword(user *User, label, password string) (int64, error) {
	if user.IsAdmin {
		return 0, ErrAdminNotTracked
	}
	if label = strings.TrimSpace(label); label == "" {
		label = "Phone"
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`INSERT INTO app_passwords (user_id, label, password_hash, created_at) VALUES (?, ?, ?, ?)`,
		user.ID, label, string(hash), time.Now().Unix())
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// CheckAppPassword signs a phone in. The web password is never accepted here.
func (s *Store) CheckAppPassword(username, password string) (*User, error) {
	rows, err := s.db.Query(`SELECT u.id, u.username, u.display_name, u.is_admin, a.id, a.password_hash
		FROM app_passwords a JOIN users u ON u.id = a.user_id WHERE u.username = ?`, strings.ToLower(username))
	if err != nil {
		return nil, err
	}
	type cand struct {
		u    User
		id   int64
		hash string
	}
	var cands []cand
	for rows.Next() {
		var c cand
		u, err := s.scanUser(rows.Scan, &c.id, &c.hash)
		if err != nil {
			rows.Close()
			return nil, err
		}
		c.u = *u
		cands = append(cands, c)
	}
	rows.Close()
	if len(cands) == 0 {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return nil, ErrBadLogin
	}
	for _, c := range cands {
		if bcrypt.CompareHashAndPassword([]byte(c.hash), []byte(password)) == nil {
			s.db.Exec(`UPDATE app_passwords SET last_used_at = ?, silence_alerted = 0 WHERE id = ?`, time.Now().Unix(), c.id)
			u := c.u
			u.AppPassword = c.id
			return &u, nil
		}
	}
	return nil, ErrBadLogin
}

func (s *Store) AppPasswords(userID int64) ([]AppPassword, error) {
	rows, err := s.db.Query(`SELECT id, label, created_at, last_used_at FROM app_passwords WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppPassword{}
	for rows.Next() {
		var a AppPassword
		var last sql.NullInt64
		if err := rows.Scan(&a.ID, &a.Label, &a.CreatedAt, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			a.LastUsedAt = &last.Int64
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

type SilentPhone struct {
	ID, UserID int64
	Label      string
	LastUsedAt int64
}

// SilentPhones: phones that have reported before but not since `before`, and whose owner wasn't told
// yet. Phones whose last message says Paused (m = -1) are quiet on purpose and left out.
func (s *Store) SilentPhones(sealer *Sealer, before int64) ([]SilentPhone, error) {
	rows, err := s.db.Query(`SELECT a.id, a.user_id, a.label, a.last_used_at, u.username, COALESCE(a.device, ''), l.data
		FROM app_passwords a JOIN users u ON u.id = a.user_id
		LEFT JOIN last_locations l ON l.user_id = a.user_id AND l.device = a.device
		WHERE a.last_used_at < ? AND a.silence_alerted = 0 AND u.is_admin = 0`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SilentPhone
	for rows.Next() {
		var p SilentPhone
		var username, device string
		var last []byte
		if err := rows.Scan(&p.ID, &p.UserID, &p.Label, &p.LastUsedAt, &username, &device, &last); err != nil {
			return nil, err
		}
		if last != nil {
			if loc, err := openLocation(sealer, username, device, last); err == nil && num(loc["m"]) == -1 {
				continue
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// MarkSilenceAlerted: told once per silence; the phone's next sign-in clears it.
func (s *Store) MarkSilenceAlerted(id int64) error {
	_, err := s.db.Exec(`UPDATE app_passwords SET silence_alerted = 1 WHERE id = ?`, id)
	return err
}

// NoteDevice remembers which device name an app password publishes as.
func (s *Store) NoteDevice(appPassword int64, device string) error {
	_, err := s.db.Exec(`UPDATE app_passwords SET device = ? WHERE id = ? AND device IS NOT ?`, device, appPassword, device)
	return err
}

// DeleteAppPassword revokes a phone and takes its device off the map (its history stays), unless
// another of the person's phones publishes under the same device name.
func (s *Store) DeleteAppPassword(userID, id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var label string
	var device sql.NullString
	err = tx.QueryRow(`SELECT label, device FROM app_passwords WHERE id = ? AND user_id = ?`, id, userID).Scan(&label, &device)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !device.Valid { // not published since this was added: the name it was set up with
		device.String = deviceIDFor(label, id)
	}
	if _, err := tx.Exec(`DELETE FROM app_passwords WHERE id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM last_locations WHERE user_id = ? AND device = ?
		AND NOT EXISTS (SELECT 1 FROM app_passwords WHERE user_id = ? AND device = ?)`, userID, device.String, userID, device.String); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UserByName(username string) (*User, error) {
	u, err := s.scanUser(s.db.QueryRow(`SELECT id, username, display_name, is_admin FROM users WHERE username = ?`, strings.ToLower(username)).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// ---- SOS ----

// SetSOS records the person's SOS state and reports whether it changed (started or ended).
func (s *Store) SetSOS(userID int64, active bool, reason string) (bool, error) {
	if active {
		res, err := s.db.Exec(`INSERT OR IGNORE INTO sos (user_id, reason, started_at) VALUES (?, ?, ?)`, userID, reason, time.Now().Unix())
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n == 1, nil
	}
	res, err := s.db.Exec(`DELETE FROM sos WHERE user_id = ?`, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

type ActiveSOS struct {
	Reason string
	Since  int64
}

// ActiveSOS: everyone currently in SOS, by username. The sos table, not the last message, is the truth.
func (s *Store) ActiveSOS() (map[string]ActiveSOS, error) {
	rows, err := s.db.Query(`SELECT u.username, o.reason, o.started_at FROM sos o JOIN users u ON u.id = o.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ActiveSOS{}
	for rows.Next() {
		var name string
		var a ActiveSOS
		if err := rows.Scan(&name, &a.Reason, &a.Since); err != nil {
			return nil, err
		}
		out[name] = a
	}
	return out, rows.Err()
}

// AlertTopic: each person's own unguessable ntfy topic for alerts about their groups.
func (s *Store) AlertTopic(userID int64) (string, error) {
	var username string
	var blob []byte
	if err := s.db.QueryRow(`SELECT username, alert_topic FROM users WHERE id = ?`, userID).Scan(&username, &blob); err != nil {
		return "", err
	}
	if len(blob) > 0 {
		plain, err := s.sealer.Open(blob, "alert/"+username)
		if err != nil {
			return "", fmt.Errorf("alert topic of %s: %w (wrong key file?)", username, err)
		}
		return string(plain), nil
	}
	t := "tk-" + randomToken(16)
	_, err := s.db.Exec(`UPDATE users SET alert_topic = ? WHERE id = ?`, s.sealer.Seal([]byte(t), "alert/"+username), userID)
	return t, err
}

// AlertTopicsFor: the alert topics of everyone who can see this person, except the person.
func (s *Store) AlertTopicsFor(userID int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT u.id FROM users u
		JOIN memberships m2 ON m2.user_id = u.id
		JOIN memberships m1 ON m1.group_id = m2.group_id AND m1.user_id = ?
		WHERE u.id != ? AND u.is_admin = 0`, userID, userID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	out := []string{}
	for _, id := range ids {
		t, err := s.AlertTopic(id)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}
