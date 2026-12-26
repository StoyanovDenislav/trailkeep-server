# syntax=docker/dockerfile:1.7
# Trailkeep: server + web app in one small image.
#
#   docker build -t trailkeep .                                   # web app from GitHub (FRONTEND_REF)
#   docker build --build-context frontend-src=../frontend -t trailkeep .   # web app from a local checkout
#

ARG FRONTEND_REF=trailkeep

# --- web app source (overridable with --build-context frontend-src=...) ---
FROM scratch AS frontend-src
ARG FRONTEND_REF
ADD https://github.com/StoyanovDenislav/trailkeep-frontend.git#${FRONTEND_REF} /

# --- build the web app ---
# plain JS/CSS output: build once natively, not under arm64 emulation (npm ci hung there for 6 h)
FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src
COPY --from=frontend-src package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY --from=frontend-src index.html vite.config.js ./
COPY --from=frontend-src public ./public
COPY --from=frontend-src src ./src
RUN npx vite build

# --- build the server (pure Go, no C toolchain needed) ---
FROM golang:1.27-alpine AS server
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /trailkeep . \
 && mkdir -p /empty/data /empty/keys

# --- final image: no shell, no package manager, runs as an unprivileged user ---
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=server /trailkeep /usr/local/bin/trailkeep
COPY --from=web /src/dist /srv/web
# Named volumes take these owners: the server can write its data and key without root
COPY --from=server --chown=65532:65532 /empty/data /data
COPY --from=server --chown=65532:65532 /empty/keys /keys
ENV TRAILKEEP_DB=/data/trailkeep.db \
    TRAILKEEP_KEY_FILE=/keys/trailkeep.key \
    TRAILKEEP_CERT_DIR=/data/certs \
    TRAILKEEP_WEB=/srv/web \
    TRAILKEEP_LISTEN=:80
VOLUME ["/data", "/keys"]
EXPOSE 80 443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/usr/local/bin/trailkeep", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/trailkeep"]
CMD ["serve"]
