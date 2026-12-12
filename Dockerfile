# syntax=docker/dockerfile:1
# One binary, two roles: `api` (connect-api) and `relay` (connect-relay), chosen by the argument.
FROM golang:1.27@sha256:5f1b98fa02fe396ebce2a0227a0e08309e11792915b9dd2e1f71053d7e7e6666 AS source
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# Explicit inputs only: deploy/local (with generated local keys) and docs never enter the build.
COPY cmd ./cmd
COPY internal ./internal
FROM source AS build
COPY db/migrations ./db/migrations
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hsulab-connect ./cmd/hsulab-connect

# Build the independent ingress explicitly with --target edge. The
# default image and release entry point remain the API and relay.
FROM source AS build-edge
RUN CGO_ENABLED=0 GOOS=linux go build -tags connect2 -trimpath -ldflags="-s -w" -o /out/hsulab-edge ./cmd/hsulab-edge

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS edge
COPY --from=build-edge /out/hsulab-edge /usr/local/bin/hsulab-edge
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/hsulab-edge"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS connect
COPY --from=build /out/hsulab-connect /usr/local/bin/hsulab-connect
COPY --from=build /src/db/migrations /migrations
USER nonroot:nonroot
ENV CONNECT_MIGRATIONS_DIR=/migrations
ENTRYPOINT ["/usr/local/bin/hsulab-connect"]
CMD ["api"]
