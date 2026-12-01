# syntax=docker/dockerfile:1
# One binary, two roles: `api` (connect-api) and `relay` (connect-relay), chosen by the argument.
FROM golang:1.27@sha256:5f1b98fa02fe396ebce2a0227a0e08309e11792915b9dd2e1f71053d7e7e6666 AS build
WORKDIR /src
# The protocol module is a temporary local replace (go.mod: ../hsulab-connect-protocol) until it is published.
# The build needs the named context `protocol` (the sibling checkout). Remove this line with the replace.
COPY --from=protocol . /hsulab-connect-protocol
COPY go.mod go.sum ./
RUN go mod download
# Explicit inputs only: deploy/local (with generated local keys) and docs never enter the build.
COPY cmd ./cmd
COPY internal ./internal
COPY db/migrations ./db/migrations
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hsulab-connect ./cmd/hsulab-connect

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/hsulab-connect /usr/local/bin/hsulab-connect
COPY --from=build /src/db/migrations /migrations
USER nonroot:nonroot
ENV CONNECT_MIGRATIONS_DIR=/migrations
ENTRYPOINT ["/usr/local/bin/hsulab-connect"]
CMD ["api"]
