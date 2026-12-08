# Build the manager binary.
#
# The builder runs on the build host's platform ($BUILDPLATFORM) and cross-compiles for the target
# (CGO is off), so multi-arch builds do not run the Go toolchain under QEMU emulation.
#
# Base images are pinned by digest so a rebuild of the same commit uses the same bytes. The golang tag must
# equal the toolchain line of go.mod, which CI and local builds use; TestDockerfileGoMatchesToolchain (test/ci)
# fails when they differ, so a Go bump changes the toolchain line and this tag and digest in one PR.
FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS builder
ARG TARGETOS
ARG TARGETARCH
# VERSION is stamped into the binary and logged at startup (the release tag in CI).
ARG VERSION=dev

WORKDIR /workspace
# Copy the Go Modules manifests
COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

# Copy the go source
COPY cmd/ cmd/
COPY api/ api/
COPY internal/ internal/

# -trimpath drops local paths from the binary, so the same source builds the same binary anywhere.
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o manager ./cmd

# Use distroless as minimal base image to package the manager binary
# Refer to https://github.com/GoogleContainerTools/distroless for more details
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
WORKDIR /
COPY --from=builder /workspace/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
