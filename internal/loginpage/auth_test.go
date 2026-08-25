package loginpage

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestTokenExpiryAndSignature(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	manager := tokenManager{
		secret: []byte("01234567890123456789012345678901"),
		issuer: "test", ttl: time.Minute, now: func() time.Time { return now },
	}
	token, err := manager.issue("alice")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.validate(token)
	if err != nil || claims.Subject != "alice" {
		t.Fatalf("valid token rejected: claims=%#v err=%v", claims, err)
	}

	manager.now = func() time.Time { return now.Add(time.Minute) }
	if _, err := manager.validate(token); err == nil {
		t.Fatal("expired token was accepted")
	}
	manager.now = func() time.Time { return now }
	if _, err := manager.validate(token + "x"); err == nil {
		t.Fatal("token with invalid signature was accepted")
	}
}

func TestHashPasswordCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := Run([]string{"hash-password", "-cost", "4"}, strings.NewReader("secret\n"), &stdout, &stderr, "test"); err != nil {
		t.Fatal(err)
	}
	hash := strings.TrimSpace(stdout.String())
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("secret")); err != nil {
		t.Fatalf("command produced an unusable hash: %v", err)
	}
}

func TestSafeReturnTo(t *testing.T) {
	tests := map[string]string{
		"":                          "/",
		"/dashboard?q=1":            "/dashboard?q=1",
		"https://evil.example/path": "/",
		"//evil.example/path":       "/",
		"/_auth/logout":             "/",
		"relative":                  "/",
	}
	for input, want := range tests {
		if got := safeReturnTo(input); got != want {
			t.Errorf("safeReturnTo(%q) = %q, want %q", input, got, want)
		}
	}
}
