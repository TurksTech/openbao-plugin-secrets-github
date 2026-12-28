# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/openbao-plugin-secrets-github ./cmd/openbao-plugin-secrets-github

# OpenBao 2.x declarative OCI plugins expect a single static binary at `/` with matching ENTRYPOINT.
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/TurksTech/openbao-plugin-secrets-github"
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=builder /out/openbao-plugin-secrets-github /openbao-plugin-secrets-github
ENTRYPOINT ["/openbao-plugin-secrets-github"]
