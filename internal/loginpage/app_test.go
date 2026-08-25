package loginpage

import (
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestAuthenticationAndTransparentProxy(t *testing.T) {
	type receivedRequest struct {
		method, requestURI, host, header, forwardedFor, body string
	}
	received := make(chan receivedRequest, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- receivedRequest{
			method: r.Method, requestURI: r.URL.RequestURI(), host: r.Host,
			header: r.Header.Get("X-Custom-Header"), forwardedFor: r.Header.Get("X-Forwarded-For"), body: string(body),
		}
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("upstream response"))
	}))
	defer upstream.Close()

	app := newTestApplication(t, upstream.URL, "DEFAULT TEMPLATE {{.ReturnTo}} {{.Error}}")
	server := httptest.NewServer(app.handler())
	defer server.Close()

	client := server.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

	unauthorized, err := client.Get(server.URL + "/private?view=full")
	if err != nil {
		t.Fatal(err)
	}
	unauthorizedBody, _ := io.ReadAll(unauthorized.Body)
	_ = unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusUnauthorized || !strings.Contains(string(unauthorizedBody), "/private?view=full") {
		t.Fatalf("unexpected unauthorized response: status=%d body=%q", unauthorized.StatusCode, unauthorizedBody)
	}

	form := url.Values{"username": {"admin"}, "password": {"correct horse battery staple"}, "return_to": {"/private?view=full"}}
	login, err := client.PostForm(server.URL+authPrefix+"login", form)
	if err != nil {
		t.Fatal(err)
	}
	defer login.Body.Close()
	if login.StatusCode != http.StatusSeeOther || login.Header.Get("Location") != "/private?view=full" {
		t.Fatalf("unexpected login response: status=%d location=%q", login.StatusCode, login.Header.Get("Location"))
	}
	cookies := login.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "access_token" || !cookies[0].HttpOnly || cookies[0].Secure {
		t.Fatalf("unexpected auth cookie: %#v", cookies)
	}

	request, err := http.NewRequest(http.MethodPatch, server.URL+"/api/items/42?mode=raw&mode=full", strings.NewReader("request body"))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "public.example.test"
	request.Header.Set("X-Custom-Header", "preserve-me")
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	request.AddCookie(cookies[0])
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	responseBody, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusCreated || response.Header.Get("X-Upstream") != "yes" || string(responseBody) != "upstream response" {
		t.Fatalf("unexpected proxy response: status=%d header=%q body=%q", response.StatusCode, response.Header.Get("X-Upstream"), responseBody)
	}

	got := <-received
	if got.method != http.MethodPatch || got.requestURI != "/api/items/42?mode=raw&mode=full" || got.host != "public.example.test" || got.header != "preserve-me" || got.forwardedFor != "192.0.2.10" || got.body != "request body" {
		t.Fatalf("proxied request changed: %#v", got)
	}
}

func TestBearerTokenAndInvalidToken(t *testing.T) {
	upstreamCalled := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalled++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	app := newTestApplication(t, upstream.URL, "login")

	token, err := app.tokens.issue("admin")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/resource", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.handler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || upstreamCalled != 1 {
		t.Fatalf("valid bearer token was rejected: status=%d calls=%d", response.Code, upstreamCalled)
	}

	request = httptest.NewRequest(http.MethodGet, "/resource", nil)
	request.Header.Set("Authorization", "Bearer "+token+"tampered")
	response = httptest.NewRecorder()
	app.handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || upstreamCalled != 1 {
		t.Fatalf("invalid bearer token was accepted: status=%d calls=%d", response.Code, upstreamCalled)
	}
}

func TestLoginRejectsBadCredentialsAndOpenRedirect(t *testing.T) {
	app := newTestApplication(t, "http://127.0.0.1:1", "{{.Error}}")
	form := url.Values{"username": {"admin"}, "password": {"wrong"}, "return_to": {"https://evil.example/steal"}}
	request := httptest.NewRequest(http.MethodPost, authPrefix+"login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	app.handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "Invalid username or password") {
		t.Fatalf("bad credentials response: status=%d body=%q", response.Code, response.Body.String())
	}

	form.Set("password", "correct horse battery staple")
	request = httptest.NewRequest(http.MethodPost, authPrefix+"login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	app.handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("open redirect was not rejected: status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
}

func TestCustomTemplateIsLoaded(t *testing.T) {
	app := newTestApplication(t, "http://127.0.0.1:1", "CUSTOM PAGE: {{.ServiceName}} {{.ReturnTo}}")
	request := httptest.NewRequest(http.MethodGet, "/secret", nil)
	response := httptest.NewRecorder()
	app.handler().ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "CUSTOM PAGE: Test Service /secret") {
		t.Fatalf("custom template was not rendered: %q", response.Body.String())
	}
}

func TestBundledTemplateSupportsThemesAndEscapesServiceName(t *testing.T) {
	page, err := template.ParseFiles("../../templates/login.html")
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := page.Execute(&output, loginView{ServiceName: `<script>alert("x")</script>`, ReturnTo: "/"}); err != nil {
		t.Fatal(err)
	}
	html := output.String()
	if !strings.Contains(html, "prefers-color-scheme: dark") {
		t.Fatal("bundled template has no automatic dark theme")
	}
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Fatal("service name was not HTML-escaped")
	}
}

func newTestApplication(t *testing.T, upstreamURL, page string) *application {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	templatePath := filepath.Join(t.TempDir(), "login.html")
	if err := os.WriteFile(templatePath, []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	parsedUpstream, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{
		Upstream: parsedUpstream, ServiceName: "Test Service", Username: "admin", PasswordHash: string(hash),
		JWTSecret: []byte("01234567890123456789012345678901"), JWTTTL: time.Hour,
		JWTIssuer: "test", CookieName: "access_token", TemplatePath: templatePath,
	}
	app, err := newApplication(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return app
}
