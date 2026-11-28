# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/cloudleaf ./cmd/cloudleaf && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/demo-agent ./cmd/demo-agent

# Hardened, zero-shell distroless image for the demo prompt-injection agent
FROM gcr.io/distroless/static-debian12:nonroot AS demo-agent
ARG VERSION=0.1.0
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.title="cloudleaf-demo-agent" \
      org.opencontainers.image.description="Cloudleaf demo AI ops ticket agent simulator" \
      org.opencontainers.image.source="https://github.com/goceylan/cloudleaf-k8s" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}"
COPY --from=builder --chmod=0555 /out/demo-agent /demo-agent
# nonroot:nonroot (UID/GID 65532 in distroless)
USER 65532:65532
EXPOSE 8090
ENTRYPOINT ["/demo-agent"]

# Default target: hardened, zero-shell distroless image for Cloudleaf operator & CLI
FROM gcr.io/distroless/static-debian12:nonroot AS operator
ARG VERSION=0.1.0
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.title="cloudleaf-operator" \
      org.opencontainers.image.description="Autonomous Kubernetes deception and 100% reversible runtime containment operator" \
      org.opencontainers.image.source="https://github.com/goceylan/cloudleaf-k8s" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}"
COPY --from=builder --chmod=0555 /out/cloudleaf /cloudleaf
# nonroot:nonroot (UID/GID 65532 in distroless)
USER 65532:65532
EXPOSE 8443 8444 8081
ENTRYPOINT ["/cloudleaf", "operator"]
