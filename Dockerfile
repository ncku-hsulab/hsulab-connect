# syntax=docker/dockerfile:1
# One binary, two roles: `api` (connect-api) and `relay` (connect-relay), chosen by the argument.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/hsulab-connect ./cmd/hsulab-connect

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hsulab-connect /usr/local/bin/hsulab-connect
COPY --from=build /src/db/migrations /migrations
USER nonroot:nonroot
ENV CONNECT_MIGRATIONS_DIR=/migrations
ENTRYPOINT ["/usr/local/bin/hsulab-connect"]
CMD ["api"]
