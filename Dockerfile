# Build stage
FROM golang:1.24-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /build

# Copy go mod files first for better caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-w -s -s" -o /webalyzer ./cmd/webalyzer

# Final stage - distroless for smaller image size
FROM gcr.io/distroless/static:nonroot

# Metadata
LABEL maintainer="Dony Wibowo <dony@dony.me>"
LABEL description="Webalyzer - Technology detection for websites (Go port of Wappalyzer)"
LABEL org.opencontainers.image.source="https://github.com/ashcoft/webalyzer"
LABEL org.opencontainers.image.version="latest"

# Copy binary from builder
COPY --from=builder /webalyzer /app/webalyzer

# Create non-root user
USER nonroot:nonroot

WORKDIR /app

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["/webalyzer", "https://example.com"] || exit 1

# Entry point
ENTRYPOINT ["/app/webalyzer"]
CMD ["https://example.com"]