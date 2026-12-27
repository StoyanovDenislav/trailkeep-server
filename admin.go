package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Admin API: only admin accounts (management accounts that are never tracked).
func (s *Server) adminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/users", s.withAdmin(s.adminUsers))
	mux.HandleFunc("POST /api/admin/users", s.withAdmin(s.adminAddUser))
	mux.HandleFunc("POST /api/admin/users/{username}/password", s.withAdmin(s.adminSetPassword))
	mux.HandleFunc("DELETE /api/admin/users/{username}", s.withAdmin(s.adminDeleteUser))
	mux.HandleFunc("POST /api/admin/users/{username}/reset-2fa", s.withAdmin(s.adminReset2FA))
	mux.HandleFunc("GET /api/admin/groups", s.withAdmin(s.adminGroups))
	mux.HandleFunc("POST /api/admin/groups", s.withAdmin(s.adminAddGroup))
	mux.HandleFunc("DELETE /api/admin/groups/{id}", s.withAdmin(s.adminDeleteGroup))
	mux.HandleFunc("POST /api/admin/groups/{id}/members", s.withAdmin(s.adminAddMember))
	mux.HandleFunc("DELETE /api/admin/groups/{id}/members/{username}", s.withAdmin(s.adminRemoveMember))
	mux.HandleFunc("POST /api/admin/groups/{id}/invites", s.withAdmin(s.adminInvite))
	mux.HandleFunc("POST /api/admin/test-sos", s.withAdmin(s.adminTestSOS))
	mux.HandleFunc("GET /api/admin/test-sos", s.withAdmin(s.adminTestSOSStatus))
}

func (s *Server) withAdmin(h sessionHandler) http.HandlerFunc {
	return s.withSession(func(w http.ResponseWriter, r *http.Request, user *User) {
		if !user.IsAdmin {
			http.Error(w, "Only admin accounts can do this.", http.StatusForbidden)
			return
		}
		h(w, r, user)
	})
}

// sentence turns a store error into the plain sentence the UI shows.
func sentence(err error) string {
	msg := err.Error()
	return strings.ToUpper(msg[:1]) + msg[1:] + "."
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(v); err != nil {
		http.Error(w, "The request is not valid JSON.", http.StatusBadRequest)
		return false
	}
	return true
}

func groupID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "No such group.", http.StatusNotFound)
		return 0, false
	}
	return id, true
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request, _ *User) {
	users, err := s.store.AllUsers()
	if err != nil {
		http.Error(w, "Could not load people.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, users)
}

func (s *Server) adminAddUser(w http.ResponseWriter, r *http.Request, _ *User) {
	var in struct{ Username, Name, Password string }
	if !decode(w, r, &in) {
		return
	}
	u, err := s.store.AddUser(in.Username, in.Name, in.Password, false)
	if err == nil {
		err = s.store.SetTemporaryPassword(u.Username, in.Password) // they choose their own at first sign-in
	}
	switch {
	case errors.Is(err, ErrBadName), errors.Is(err, ErrShortPass), errors.Is(err, ErrBadDisplayName):
		http.Error(w, sentence(err), http.StatusBadRequest)
		return
	case err != nil:
		http.Error(w, "That username is taken. Try another.", http.StatusBadRequest)
		return
	}
	writeJSON(w, u)
}

func (s *Server) adminSetPassword(w http.ResponseWriter, r *http.Request, _ *User) {
	var in struct{ Password string }
	if !decode(w, r, &in) {
		return
	}
	switch err := s.store.SetTemporaryPassword(r.PathValue("username"), in.Password); {
	case errors.Is(err, ErrShortPass):
		http.Error(w, sentence(err), http.StatusBadRequest)
	case errors.Is(err, ErrNotFound):
		http.Error(w, "No such person.", http.StatusNotFound)
	case err != nil:
		http.Error(w, "Could not change the password.", http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) adminDeleteUser(w http.ResponseWriter, r *http.Request, me *User) {
	if r.PathValue("username") == me.Username {
		http.Error(w, "You can't delete the account you are signed in with.", http.StatusBadRequest)
		return
	}
	switch err := s.store.DeleteUser(r.PathValue("username")); {
	case errors.Is(err, ErrNotFound):
		http.Error(w, "No such person.", http.StatusNotFound)
	case err != nil:
		http.Error(w, "Could not delete that person.", http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) adminGroups(w http.ResponseWriter, r *http.Request, _ *User) {
	groups, err := s.store.AllGroups()
	if err != nil {
		http.Error(w, "Could not load groups.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, groups)
}

func (s *Server) adminAddGroup(w http.ResponseWriter, r *http.Request, _ *User) {
	var in struct{ Name string }
	if !decode(w, r, &in) {
		return
	}
	g, err := s.store.CreateGroup(in.Name)
	if err != nil {
		http.Error(w, sentence(err), http.StatusBadRequest)
		return
	}
	writeJSON(w, g)
}

func (s *Server) adminDeleteGroup(w http.ResponseWriter, r *http.Request, _ *User) {
	id, ok := groupID(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteGroup(id); err != nil {
		http.Error(w, "No such group.", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminAddMember(w http.ResponseWriter, r *http.Request, _ *User) {
	id, ok := groupID(w, r)
	if !ok {
		return
	}
	var in struct{ Username string }
	if !decode(w, r, &in) {
		return
	}
	switch err := s.store.AddMember(id, in.Username); {
	case errors.Is(err, ErrAdminNotTracked):
		http.Error(w, sentence(err), http.StatusBadRequest)
	case errors.Is(err, ErrNotFound):
		http.Error(w, "No such group or person.", http.StatusNotFound)
	case err != nil:
		http.Error(w, "Could not add them to the group.", http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) adminRemoveMember(w http.ResponseWriter, r *http.Request, _ *User) {
	id, ok := groupID(w, r)
	if !ok {
		return
	}
	if err := s.store.RemoveMember(id, r.PathValue("username")); err != nil {
		http.Error(w, "They are not in that group.", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminInvite(w http.ResponseWriter, r *http.Request, me *User) {
	id, ok := groupID(w, r)
	if !ok {
		return
	}
	code, expires, err := s.store.NewInviteAsAdmin(id, me.ID)
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "No such group.", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Could not create the invite.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"url": s.baseURL(r) + "/join/" + code, "expiresAt": expires.Unix()})
}

// adminReset2FA: for a lost authenticator; they set it up again at their next sign-in.
func (s *Server) adminReset2FA(w http.ResponseWriter, r *http.Request, _ *User) {
	if err := s.store.ResetTOTP(r.PathValue("username")); err != nil {
		http.Error(w, "No such person.", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
