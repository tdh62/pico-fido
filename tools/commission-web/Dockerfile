# Build stage
FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -o commission-web ./

# Runtime stage
FROM alpine:3.20
WORKDIR /srv
COPY --from=builder /app/commission-web /usr/local/bin/commission-web
EXPOSE 8080
CMD ["/usr/local/bin/commission-web"]
