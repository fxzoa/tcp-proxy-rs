# ==============================================================================
# Stage 1: Build stage
# ==============================================================================
FROM rust:alpine AS builder

RUN apk add --no-cache musl-dev ca-certificates tzdata

WORKDIR /build

COPY Cargo.toml Cargo.lock* ./
COPY src/ ./src/

RUN cargo build --release --locked 2>/dev/null || cargo build --release
RUN adduser -D -g '' -u 1000 appuser

# ==============================================================================
# Stage 2: Runtime stage
# ==============================================================================
FROM alpine:latest

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group
COPY --from=builder /build/target/release/tcp-proxy-rs /app/tcp-proxy-rs

USER appuser

EXPOSE 8080

ENTRYPOINT ["/app/tcp-proxy-rs"]
