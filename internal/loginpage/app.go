package loginpage

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const authPrefix = "/_auth/"

type application struct {
	cfg      config
	logger   *slog.Logger
	template *template.Template
	tokens   tokenManager
	proxy    *httputil.ReverseProxy
}

type loginView struct {
	Error       string
	ReturnTo    string
	Username    string
	ServiceName string
}

func newApplication(cfg config, logger *slog.Logger) (*application, error) {
	page, err := template.ParseFiles(cfg.TemplatePath)
	if err != nil {
		return nil, err
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = cfg.Upstream.Scheme
			request.Out.URL.Host = cfg.Upstream.Host
			for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if values := request.In.Header.Values(name); len(values) > 0 {
					request.Out.Header[name] = append([]string(nil), values...)
				}
			}
			// Keep Out.Host and all end-to-end headers unchanged. ReverseProxy
			// only removes hop-by-hop headers required by HTTP semantics.
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream request failed", "error", err, "method", r.Method, "path", r.URL.Path)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}

	return &application{
		cfg: cfg, logger: logger, template: page, proxy: proxy,
		tokens: tokenManager{secret: cfg.JWTSecret, issuer: cfg.JWTIssuer, ttl: cfg.JWTTTL, now: time.Now},
	}, nil
}

func (a *application) handler() http.Handler {
	return http.HandlerFunc(a.route)
}

func (a *application) route(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case authPrefix + "healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	case authPrefix + "login":
		a.login(w, r)
		return
	case authPrefix + "logout":
		a.logout(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, authPrefix) {
		http.NotFound(w, r)
		return
	}

	if _, ok := a.authenticate(r); !ok {
		a.renderLogin(w, r.URL.RequestURI(), "", http.StatusUnauthorized)
		return
	}
	a.proxy.ServeHTTP(w, r)
}

func (a *application) authenticate(r *http.Request) (tokenClaims, bool) {
	if cookie, err := r.Cookie(a.cfg.CookieName); err == nil {
		claims, err := a.tokens.validate(cookie.Value)
		if err == nil {
			return claims, true
		}
	}
	if token, ok := bearerToken(r.Header.Get("Authorization")); ok {
		claims, err := a.tokens.validate(token)
		if err == nil {
			return claims, true
		}
	}
	return tokenClaims{}, false
}

func (a *application) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		a.renderLogin(w, safeReturnTo(r.URL.Query().Get("return_to")), "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	returnTo := safeReturnTo(r.Form.Get("return_to"))
	username := r.Form.Get("username")
	passwordOK := bcrypt.CompareHashAndPassword([]byte(a.cfg.PasswordHash), []byte(r.Form.Get("password"))) == nil
	if username != a.cfg.Username || !passwordOK {
		a.renderLogin(w, returnTo, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	token, err := a.tokens.issue(username)
	if err != nil {
		a.logger.Error("failed to issue token", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cfg.CookieName, Value: token, Path: "/", HttpOnly: true,
		Secure: a.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
		MaxAge: int(a.cfg.JWTTTL.Seconds()), Expires: time.Now().Add(a.cfg.JWTTTL),
	})
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (a *application) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cfg.CookieName, Value: "", Path: "/", HttpOnly: true,
		Secure: a.cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
		MaxAge: -1, Expires: time.Unix(1, 0),
	})
	http.Redirect(w, r, authPrefix+"login", http.StatusSeeOther)
}

func (a *application) renderLogin(w http.ResponseWriter, returnTo, message string, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := a.template.Execute(w, loginView{
		Error: message, ReturnTo: safeReturnTo(returnTo),
		Username: a.cfg.Username, ServiceName: a.cfg.ServiceName,
	}); err != nil {
		a.logger.Error("failed to render login template", "error", err)
	}
}

func safeReturnTo(value string) string {
	if value == "" {
		return "/"
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") || strings.HasPrefix(parsed.Path, authPrefix) {
		return "/"
	}
	return parsed.RequestURI()
}

func serve(cfg config, logger *slog.Logger) error {
	app, err := newApplication(cfg, logger)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: cfg.ListenAddr, Handler: app.handler(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		BaseContext:       func(net.Listener) context.Context { return context.Background() },
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
		}
	}()

	logger.Info("authentication proxy listening", "address", cfg.ListenAddr, "upstream", cfg.Upstream.Redacted())
	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
