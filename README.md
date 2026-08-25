# GOLP

Small authentication reverse proxy for putting a login page in front of one HTTP service. A request with a valid JWT in the `access_token` cookie (or in `Authorization: Bearer ...`) is streamed to the upstream. Other requests receive a replaceable HTML login form.

The proxy preserves the method, path, query string, body, original `Host`, and end-to-end request headers. Go's reverse proxy still removes hop-by-hop headers as required by HTTP. The reserved `/_auth/` prefix is handled locally and is not forwarded upstream.

## Quick start with Docker Compose

Create the local configuration and build the image:

```sh
cp .env.example auth-proxy.env
docker compose build
```

Generate a password hash without putting the clear-text password in a command argument:

```sh
docker compose run --rm -T auth-proxy hash-password < password.txt
```

For an interactive, hidden prompt:

```sh
docker compose run --rm auth-proxy hash-password
```

Insert the generated bcrypt hash into `auth-proxy.env` and generate an independent JWT signing secret, for example with `openssl rand -base64 48`. The Compose file reads this file in raw mode so `$` characters in bcrypt hashes are never interpolated. Then run:

```sh
docker compose up -d
```

The example configuration exposes the proxy at `http://localhost:8080` and therefore sets `COOKIE_SECURE=false`. Use HTTPS and set it back to `true` outside local development. Keep the upstream service off publicly exposed ports if this proxy is its access boundary.

## Configuration

| Environment variable | Required | Default | Meaning |
|---|---:|---|---|
| `UPSTREAM_URL` | yes | — | Upstream origin such as `http://app:3000`; no path, query, or credentials |
| `AUTH_PASSWORD_HASH` | yes | — | bcrypt hash produced by `hash-password` |
| `JWT_SECRET` | yes | — | HMAC signing secret, at least 32 bytes |
| `SERVICE_NAME` | no | `Protected service` | Service name shown on the login page and in its title |
| `AUTH_USERNAME` | no | `admin` | Login username |
| `LISTEN_ADDR` | no | `:8080` | HTTP listen address |
| `JWT_TTL` | no | `24h` | Session duration in Go duration syntax |
| `JWT_ISSUER` | no | `login-page` | Expected JWT issuer |
| `JWT_COOKIE_NAME` | no | `access_token` | Session cookie name |
| `COOKIE_SECURE` | no | `true` | Send the cookie only over HTTPS; set `false` for plain local HTTP |
| `LOGIN_TEMPLATE_PATH` | no | `/etc/login-page/login.html` | HTML template file loaded at startup |

Terminate TLS in front of the proxy and leave `COOKIE_SECURE=true` in production. Changing `JWT_SECRET` immediately invalidates existing sessions.

## Replacing the login page

The image contains a deliberately small Go `html/template` at `/etc/login-page/login.html`. Mount a replacement read-only file at that path, as shown in `compose.yaml`. These fields are available:

- `{{.Error}}` — an authentication error, possibly empty;
- `{{.ReturnTo}}` — validated relative URL requested before login;
- `{{.Username}}` — configured username;
- `{{.ServiceName}}` — configured display name of the protected service.

The bundled page has no JavaScript or external assets. Its palette is defined by CSS custom properties and automatically follows the browser's light or dark preference through `prefers-color-scheme`. Override the variables near the top of the template to apply a custom brand or theme.

The form must submit `username`, `password`, and `return_to` to `POST /_auth/login`. Templates are parsed once at startup, so restart the container after editing the file.

Other local endpoints are `POST /_auth/logout` and `GET /_auth/healthz`.

## Project layout

```text
cmd/login-page/       executable entry point
internal/loginpage/   configuration, authentication, proxy, CLI, and tests
templates/            replaceable login page
Dockerfile            production image
compose.yaml          local/container orchestration example
```

The root intentionally contains only repository-level configuration and documentation.

## Local development

```sh
go test ./...
go vet ./...
go build ./cmd/login-page
```

## Continuous integration and releases

GitHub Actions runs formatting checks, `go vet`, race-enabled tests, and a binary build for every pushed commit and pull request.

Pushing a stable semantic-version tag publishes a multi-platform image for `linux/amd64` and `linux/arm64` to GitHub Container Registry:

```sh
git tag v1.2.3
git push origin v1.2.3
docker pull ghcr.io/reansn0w/golp:v1.2.3
```

The release also receives `1.2.3`, `1.2`, `1` (except for `v0.x.x`), and `latest` tags. The workflow accepts only tags exactly matching `v<major>.<minor>.<patch>`.
