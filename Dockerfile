FROM golang:1.25-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vpn-checker .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates \
    && addgroup -S app \
    && adduser -S -G app app \
    && mkdir -p /data \
    && chown app:app /data
COPY --from=builder /out/vpn-checker /usr/local/bin/vpn-checker
WORKDIR /app
USER app
ENTRYPOINT ["/usr/local/bin/vpn-checker"]
