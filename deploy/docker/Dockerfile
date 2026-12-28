# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM golang:1.27@sha256:a9a48511c94092783cd3f8021dc1588e1a8c38c7a1a1365dc14014785c9da7bc AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/7K-Inari/inari-server/internal/buildinfo.Version=${VERSION}" -o /out/inari-server ./cmd/inari-server
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/7K-Inari/inari-server/internal/buildinfo.Version=${VERSION}" -o /out/inari-kubeproxy ./cmd/inari-kubeproxy

# Kubectl gateway data plane (plan §7.2, ADR-0014). Published by this repo's
# release pipeline (publish.yml build-kubeproxy job, same version tags as the
# server image):
#   docker build --target kubeproxy -t ghcr.io/7k-inari/inari-kubeproxy .
# The matching chart block (values kubeproxy.*, replicaCount pinned to 1)
# lives in the inari-release-bundle chart.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS kubeproxy
COPY --from=build /out/inari-kubeproxy /inari-kubeproxy
USER nonroot:nonroot
EXPOSE 8090
ENTRYPOINT ["/inari-kubeproxy"]

# Control plane server image. Every image build MUST select its stage
# explicitly (`target: server` / `target: kubeproxy`) — this stage is kept
# last only as defense-in-depth so a target-less build still produces the
# server image. CI (ci.yaml image job) asserts both entrypoints.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS server
COPY --from=build /out/inari-server /inari-server
COPY --from=build /src/templates /templates
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/inari-server"]
