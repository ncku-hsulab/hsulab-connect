# DEV ONLY. The stand-in Portal for the local e2e stack. Build context: the hsulab-connect repo root.
# Never used for a release: release images come from the root Dockerfile, which does not build this.
FROM golang:1.27 AS build
WORKDIR /src
# Interim sibling protocol module (see the root Dockerfile); pass it as the "protocol" build context.
COPY --from=protocol . /hsulab-connect-protocol
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/devportal ./tools/devportal

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/devportal /usr/local/bin/devportal
ENTRYPOINT ["/usr/local/bin/devportal"]
