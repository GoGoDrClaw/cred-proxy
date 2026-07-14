# syntax=docker/dockerfile:1

# Stage 1: build
FROM golang:1.23-alpine AS builder

WORKDIR /src

# Download dependencies first for layer caching.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -trimpath \
    -o /cred-proxy \
    ./cmd/cred-proxy

# Stage 2: minimal runtime image
FROM alpine:3.20

# ca-certificates is required for TLS connections to upstream APIs.
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -g 1001 app && \
    adduser -u 1001 -G app -s /bin/sh -D app

COPY --from=builder /cred-proxy /usr/local/bin/cred-proxy

USER app

EXPOSE 8080 8081

ENTRYPOINT ["/usr/local/bin/cred-proxy"]
