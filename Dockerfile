# Build stage
FROM golang:1.26-alpine AS builder

ARG VERSION=dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /bin/rulesmith ./cmd/rulesmith

# Runtime stage
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /data

COPY --from=builder /bin/rulesmith /usr/local/bin/rulesmith

VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/rulesmith"]
CMD ["run", "--config=/data/rulesmith.toml"]
