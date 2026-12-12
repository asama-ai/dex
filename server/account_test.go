package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/dexidp/dex/storage"
)

func TestCheckAccountPasswordPolicy(t *testing.T) {
	tests := []struct {
		pw string
		ok bool
	}{
		{"Abcdefgh1234!", true},
		{"Ab1!", false},                // too short
		{"Abcdefghijklmnop1!x", false}, // 19 chars
		{"abcdefgh1234!", false},       // no upper
		{"ABCDEFGH1234!", false},       // no lower
		{"Abcdefghijkl!", false},       // no digit
		{"Abcdefgh12345", false},       // no symbol
		{"Abcdefgh 1234", true},        // space counts as special
		{"Abcdefgh12\n34", false},      // control char
	}
	for _, tc := range tests {
		err := checkAccountPasswordPolicy(tc.pw)
		if (err == nil) != tc.ok {
			t.Errorf("policy(%q) err=%v, want ok=%v", tc.pw, err, tc.ok)
		}
	}
}

func TestHandleAccountPassword(t *testing.T) {
	ctx := context.Background()
	httpServer, server := newTestServer(ctx, t, nil)
	defer httpServer.Close()

	oldHash, _ := bcrypt.GenerateFromPassword([]byte("OldPassword1!"), bcrypt.MinCost)
	if err := server.storage.CreatePassword(ctx, storage.Password{
		Email: "jane@example.com", Username: "jane", UserID: "jane-id", Hash: oldHash,
	}); err != nil {
		t.Fatal(err)
	}

	post := func(email, body string) int {
		req, _ := http.NewRequest(http.MethodPost, httpServer.URL+"/account/v1/password", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if email != "" {
			req.Header.Set("X-Email", email)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := post("", `{"new_password":"NewPassword1!"}`); got != http.StatusUnauthorized {
		t.Errorf("no X-Email: got %d", got)
	}
	if got := post("jane@example.com", `{"new_password":"weak"}`); got != http.StatusBadRequest {
		t.Errorf("weak password: got %d", got)
	}
	if got := post("jane@example.com", `{"new_password":"OldPassword1!"}`); got != http.StatusBadRequest {
		t.Errorf("same as current: got %d", got)
	}
	if got := post("nobody@example.com", `{"new_password":"NewPassword1!"}`); got != http.StatusConflict {
		t.Errorf("unknown user: got %d", got)
	}
	if got := post("Jane@Example.com", `{"new_password":"NewPassword1!"}`); got != http.StatusNoContent {
		t.Fatalf("valid change: got %d", got)
	}

	p, err := server.storage.GetPassword(ctx, "jane@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if bcrypt.CompareHashAndPassword(p.Hash, []byte("NewPassword1!")) != nil {
		t.Error("stored hash does not match new password")
	}
	if cost, _ := bcrypt.Cost(p.Hash); cost != accountPasswordCost {
		t.Errorf("bcrypt cost = %d, want %d", cost, accountPasswordCost)
	}

	req, _ := http.NewRequest(http.MethodGet, httpServer.URL+"/account/v1/password", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: got %d", resp.StatusCode)
	}
}
