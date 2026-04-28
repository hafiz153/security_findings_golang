# Use official Golang image as builder
FROM golang:1.22-alpine AS builder

# Set working directory
WORKDIR /app

# Copy go.mod and go.sum
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the binary
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /secscan ./cmd/secscan

# Final stage: minimal runtime image
FROM alpine:latest

# Install CA certificates for TLS connections
RUN apk --no-cache add ca-certificates

# Create non-root user
RUN addgroup -S secscan && adduser -S secscan -G secscan

# Set working directory
WORKDIR /app

# Copy binary from builder
COPY --from=builder /secscan /app/secscan

# Copy default config (optional)
COPY .secscan.yaml.example /app/.secscan.yaml

# Change to non-root user
USER secscan

# Expose REST API port
EXPOSE 8080

# Set environment variables
ENV MONGO_URI=mongodb://mongodb:27017
ENV SECSCAN_DB_NAME=secscan

# Run the binary
ENTRYPOINT ["/app/secscan"]
CMD ["serve", "--port", "8080"]
