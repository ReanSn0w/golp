package loginpage

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type config struct {
	ListenAddr        string
	Upstream          *url.URL
	ServiceName       string
	Username          string
	PasswordHash      string
	JWTSecret         []byte
	JWTTTL            time.Duration
	JWTIssuer         string
	CookieName        string
	CookieSecure      bool
	TemplatePath      string
	ShutdownTimeout   time.Duration
	ReadHeaderTimeout time.Duration
}

func loadConfigFromEnv() (config, error) {
	cfg := config{
		ListenAddr:        envOr("LISTEN_ADDR", ":8080"),
		ServiceName:       envOr("SERVICE_NAME", "Protected service"),
		Username:          envOr("AUTH_USERNAME", "admin"),
		PasswordHash:      os.Getenv("AUTH_PASSWORD_HASH"),
		JWTSecret:         []byte(os.Getenv("JWT_SECRET")),
		JWTIssuer:         envOr("JWT_ISSUER", "login-page"),
		CookieName:        envOr("JWT_COOKIE_NAME", "access_token"),
		TemplatePath:      envOr("LOGIN_TEMPLATE_PATH", "/etc/login-page/login.html"),
		ShutdownTimeout:   10 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
	}

	var err error
	cfg.Upstream, err = parseUpstream(os.Getenv("UPSTREAM_URL"))
	if err != nil {
		return config{}, err
	}
	cfg.JWTTTL, err = durationEnv("JWT_TTL", 24*time.Hour)
	if err != nil {
		return config{}, err
	}
	cfg.CookieSecure, err = boolEnv("COOKIE_SECURE", true)
	if err != nil {
		return config{}, err
	}
	if err := cfg.validate(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

func (c config) validate() error {
	if c.ListenAddr == "" {
		return errors.New("LISTEN_ADDR must not be empty")
	}
	if c.Upstream == nil {
		return errors.New("UPSTREAM_URL is required")
	}
	if strings.TrimSpace(c.ServiceName) == "" {
		return errors.New("SERVICE_NAME must not be empty")
	}
	if c.Username == "" {
		return errors.New("AUTH_USERNAME must not be empty")
	}
	if _, err := bcryptCost(c.PasswordHash); err != nil {
		return fmt.Errorf("AUTH_PASSWORD_HASH must be a valid bcrypt hash: %w", err)
	}
	if len(c.JWTSecret) < 32 {
		return errors.New("JWT_SECRET must contain at least 32 bytes")
	}
	if c.JWTTTL <= 0 {
		return errors.New("JWT_TTL must be positive")
	}
	if c.CookieName == "" || strings.ContainsAny(c.CookieName, "=; \t\r\n") {
		return errors.New("JWT_COOKIE_NAME is invalid")
	}
	if c.TemplatePath == "" {
		return errors.New("LOGIN_TEMPLATE_PATH must not be empty")
	}
	return nil
}

func parseUpstream(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("UPSTREAM_URL is required")
	}
	upstream, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse UPSTREAM_URL: %w", err)
	}
	if (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return nil, errors.New("UPSTREAM_URL must be an absolute http(s) URL")
	}
	if upstream.User != nil || upstream.RawQuery != "" || upstream.Fragment != "" {
		return nil, errors.New("UPSTREAM_URL must not contain credentials, query, or fragment")
	}
	if upstream.Path != "" && upstream.Path != "/" {
		return nil, errors.New("UPSTREAM_URL must not contain a path; request paths are preserved exactly")
	}
	return upstream, nil
}

func bcryptCost(hash string) (int, error) {
	if hash == "" {
		return 0, errors.New("value is empty")
	}
	return bcrypt.Cost([]byte(hash))
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func durationEnv(name string, fallback time.Duration) (time.Duration, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", name, err)
	}
	return value, nil
}

func boolEnv(name string, fallback bool) (bool, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("parse %s: %w", name, err)
	}
	return value, nil
}
