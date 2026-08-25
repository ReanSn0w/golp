# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/login-page ./cmd/login-page

FROM alpine:3.23
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 login-page \
    && adduser -S -D -H -u 10001 -G login-page login-page
COPY --from=build /out/login-page /usr/local/bin/login-page
COPY templates/login.html /etc/login-page/login.html
USER login-page
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --spider -q http://127.0.0.1:8080/_auth/healthz || exit 1
ENTRYPOINT ["login-page"]
CMD ["serve"]
