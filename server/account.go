package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"github.com/dexidp/dex/storage"
)

// Asama account API: lets a signed-in user set a new password for their
// password-DB account.
//
// It must only be reached through nginx: the nginx location runs the
// oauth2-proxy auth_request and overwrites X-Email with the signed-in user's
// email, so the header is trusted here. Never expose this port directly.

const (
	accountPasswordCost   = 12
	accountPasswordMinLen = 12
	accountPasswordMaxLen = 18
	localConnectorID      = "local"
)

type changePasswordRequest struct {
	NewPassword string `json:"new_password"`
}

// checkAccountPasswordPolicy mirrors the rules in the AUI Profile page.
func checkAccountPasswordPolicy(pw string) error {
	n := len([]rune(pw))
	if n < accountPasswordMinLen || n > accountPasswordMaxLen {
		return errors.New("password must be 12 to 18 characters")
	}
	var lower, upper, digit, symbol bool
	for _, r := range pw {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case unicode.IsControl(r):
			return errors.New("password contains an invalid character")
		default:
			symbol = true
		}
	}
	if !lower || !upper {
		return errors.New("password must contain upper and lower case letters")
	}
	if !digit {
		return errors.New("password must contain a number")
	}
	if !symbol {
		return errors.New("password must contain a special character")
	}
	return nil
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		reply(http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Email")))
	if email == "" {
		reply(http.StatusUnauthorized, "not authenticated")
		return
	}

	var req changePasswordRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		reply(http.StatusBadRequest, "invalid request body")
		return
	}
	if err := checkAccountPasswordPolicy(req.NewPassword); err != nil {
		reply(http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	current, err := s.storage.GetPassword(ctx, email)
	if errors.Is(err, storage.ErrNotFound) {
		reply(http.StatusConflict, "your password is managed by your sign-in provider and can't be changed here")
		return
	}
	if err != nil {
		s.logger.ErrorContext(ctx, "account: failed to get password", "err", err)
		reply(http.StatusInternalServerError, "internal error")
		return
	}

	if bcrypt.CompareHashAndPassword(current.Hash, []byte(req.NewPassword)) == nil {
		reply(http.StatusBadRequest, "choose a password you haven't used before")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), accountPasswordCost)
	if err != nil {
		s.logger.ErrorContext(ctx, "account: failed to hash password", "err", err)
		reply(http.StatusInternalServerError, "internal error")
		return
	}

	err = s.storage.UpdatePassword(ctx, email, func(old storage.Password) (storage.Password, error) {
		old.Hash = hash
		return old, nil
	})
	if err != nil {
		if strings.Contains(err.Error(), "static passwords") {
			reply(http.StatusConflict, "this account's password can't be changed here")
			return
		}
		s.logger.ErrorContext(ctx, "account: failed to update password", "err", err)
		reply(http.StatusInternalServerError, "internal error")
		return
	}

	s.revokeLocalUserSessions(r, current.UserID)
	s.logger.InfoContext(ctx, "account: password changed", "email", email)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// revokeLocalUserSessions deletes the user's refresh tokens and offline
// session for the password connector, so clients that refresh against Dex
// must sign in again. Failures are logged, not returned: the password has
// already changed.
func (s *Server) revokeLocalUserSessions(r *http.Request, userID string) {
	ctx := r.Context()
	if userID == "" {
		return
	}
	tokens, err := s.storage.ListRefreshTokens(ctx)
	if err != nil {
		s.logger.ErrorContext(ctx, "account: failed to list refresh tokens", "err", err)
		return
	}
	for _, t := range tokens {
		if t.ConnectorID != localConnectorID || t.Claims.UserID != userID {
			continue
		}
		if err := s.storage.DeleteRefresh(ctx, t.ID); err != nil && !errors.Is(err, storage.ErrNotFound) {
			s.logger.ErrorContext(ctx, "account: failed to delete refresh token", "err", err)
		}
	}
	if err := s.storage.DeleteOfflineSessions(ctx, userID, localConnectorID); err != nil && !errors.Is(err, storage.ErrNotFound) {
		s.logger.ErrorContext(ctx, "account: failed to delete offline session", "err", err)
	}
}
