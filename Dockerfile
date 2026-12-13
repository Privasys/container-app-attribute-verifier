# The Privasys Attribute Verifier, built as a reproducible single-binary
# image. Nothing is generated at first boot except key material on the
# sealed volume, so the image the platform measures is the whole of what
# runs. Single-arch and provenance-free on purpose: an OCI attestation
# index would change the manifest digest the enclave pins at
# OID 1.3.6.1.4.1.65230.3.2.

# The builder is pinned by digest so a rebuild of the same commit uses the
# same Go patch (this digest is golang:1.27-alpine at Go 1.27.5). Keep the
# patch here equal to the go line in go.mod, so CI tests what ships.
FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
# BUILD_TAGS is "devkeys" only for releases tagged -dev: their binary may
# derive keys from a local secret until the vault key exists. Production
# tags build without it, so their binary has no such code path.
ARG BUILD_TAGS=
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -tags "${BUILD_TAGS}" \
        -ldflags="-s -w -X main.version=${VERSION}" \
        -o /out/attribute-verifier ./cmd/attribute-verifier

# The verifier talks outward over HTTPS only: provider key sets, GitHub's
# API, Microsoft Graph for mail, and the Privasys back office. It needs a
# trust store and nothing else.
# Pinned by digest to a supported Alpine (3.24, supported to 2028-06): it supplies the trust store.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /out/attribute-verifier /usr/local/bin/attribute-verifier
# The manifest, served at GET /.well-known/privasys-manifest so a client
# reads the tool contract over the attested channel. CI also embeds it as
# the org.privasys.manifest label.
COPY privasys.json /privasys.json

LABEL org.privasys.config_api="POST /configure"
LABEL org.opencontainers.image.source="https://github.com/Privasys/container-app-attribute-verifier"
LABEL org.opencontainers.image.title="Privasys Attribute Verifier"
LABEL org.opencontainers.image.description="Checks the evidence behind a wallet attribute and signs a proof"

# No fixed port and no EXPOSE: the platform injects a unique $PORT.
ENTRYPOINT ["/usr/local/bin/attribute-verifier"]
