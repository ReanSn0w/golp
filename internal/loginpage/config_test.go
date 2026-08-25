package loginpage

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestParseUpstream(t *testing.T) {
	for _, value := range []string{"", "ftp://example.test", "http://", "http://example.test/base", "http://user:pass@example.test"} {
		if _, err := parseUpstream(value); err == nil {
			t.Errorf("parseUpstream(%q) unexpectedly succeeded", value)
		}
	}
	if upstream, err := parseUpstream("https://example.test:8443"); err != nil || upstream.Host != "example.test:8443" {
		t.Fatalf("valid upstream rejected: upstream=%v err=%v", upstream, err)
	}
}

func TestServiceNameFromEnvironment(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UPSTREAM_URL", "http://app:3000")
	t.Setenv("SERVICE_NAME", "Internal dashboard")
	t.Setenv("AUTH_PASSWORD_HASH", string(hash))
	t.Setenv("JWT_SECRET", "01234567890123456789012345678901")

	cfg, err := loadConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServiceName != "Internal dashboard" {
		t.Fatalf("ServiceName = %q", cfg.ServiceName)
	}
}
