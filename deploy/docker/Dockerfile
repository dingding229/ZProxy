# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-bookworm AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# 准备内置 Agent 发布包：
# - 若传入 AGENT_RELEASE_BASE_URL（如 GitHub Releases），优先下载 agent-v<AGENT_VERSION> 并用公钥验签；
#   STRICT_AGENT_DOWNLOAD=1（master-v* 正式发版）时下载或验签失败直接终止；
#   STRICT_AGENT_DOWNLOAD=0（main edge）时打印警告并退回源码编译。
# - 若未传入 AGENT_RELEASE_BASE_URL（本地 image.sh / release.sh），直接从源码交叉编译并可选签名。
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS agent-builder
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=""
ARG AGENT_VERSION=""
ARG AGENT_RELEASE_BASE_URL=""
ARG STRICT_AGENT_DOWNLOAD="0"
ARG RELEASE_PUBLIC_KEYS=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
COPY deploy/embed.go ./deploy/embed.go
COPY deploy/AGENT_VERSION ./deploy/AGENT_VERSION
COPY deploy/agent/zproxy-agent.service ./deploy/agent/zproxy-agent.service
COPY deploy/agent/zproxy-agent.openrc ./deploy/agent/zproxy-agent.openrc
COPY deploy/agent/zproxy-agent.procd ./deploy/agent/zproxy-agent.procd
COPY scripts/fetch-snell.sh ./scripts/fetch-snell.sh
RUN --mount=type=secret,id=release_private_key,target=/run/secrets/release_private_key \
    set -eu; \
    BUILD_FROM_SOURCE=1; \
    if [ -n "${AGENT_RELEASE_BASE_URL}" ]; then \
      AV="${AGENT_VERSION:-$(tr -d ' \t\r\n' < deploy/AGENT_VERSION)}"; \
      DEST="/out/dl/agent/${AV}"; \
      mkdir -p "${DEST}"; \
      BASE="${AGENT_RELEASE_BASE_URL%/}/agent-v${AV}"; \
      echo "Fetching bundled agent release agent-v${AV} from ${BASE}..."; \
      if curl -fsSL "${BASE}/manifest.json" -o "${DEST}/manifest.json" \
         && curl -fsSL "${BASE}/manifest.json.sig" -o "${DEST}/manifest.json.sig" \
         && curl -fsSL "${BASE}/zproxy-agent-linux-amd64" -o "${DEST}/zproxy-agent-linux-amd64" \
         && curl -fsSL "${BASE}/zproxy-agent-linux-arm64" -o "${DEST}/zproxy-agent-linux-arm64"; then \
        chmod 0755 "${DEST}/zproxy-agent-linux-amd64" "${DEST}/zproxy-agent-linux-arm64"; \
        if [ -n "${RELEASE_PUBLIC_KEYS}" ]; then \
          go run ./cmd/zproxy-release verify \
            -manifest "${DEST}/manifest.json" \
            -sig "${DEST}/manifest.json.sig" \
            -pub "${RELEASE_PUBLIC_KEYS}" \
            -dir "${DEST}"; \
          BUILD_FROM_SOURCE=0; \
        elif [ "${STRICT_AGENT_DOWNLOAD}" = "1" ]; then \
          echo "ERROR: RELEASE_PUBLIC_KEYS is required to verify bundled agent-v${AV}" >&2; \
          exit 1; \
        else \
          echo "WARNING: RELEASE_PUBLIC_KEYS empty; verifying binary SHA-256 only for edge bundled agent-v${AV}" >&2; \
          go run ./cmd/zproxy-release verify \
            -manifest "${DEST}/manifest.json" \
            -dir "${DEST}" \
            -skip-sig; \
          BUILD_FROM_SOURCE=0; \
        fi; \
      else \
        rm -rf "${DEST}"; \
        if [ "${STRICT_AGENT_DOWNLOAD}" = "1" ]; then \
          echo "ERROR: failed to download bundled agent release agent-v${AV} from ${BASE}" >&2; \
          exit 1; \
        fi; \
        echo "WARNING: agent-v${AV} release not found at ${BASE}; falling back to building agent from source" >&2; \
      fi; \
    fi; \
    if [ "${BUILD_FROM_SOURCE}" = "1" ]; then \
      if ! command -v unzip >/dev/null 2>&1 || ! command -v xz >/dev/null 2>&1; then \
        apt-get update -qq && apt-get install -y --no-install-recommends unzip xz-utils >/dev/null && rm -rf /var/lib/apt/lists/*; \
      fi; \
      if ! command -v upx >/dev/null 2>&1; then \
        apt-get update -qq \
          && (apt-get install -y --no-install-recommends upx-ucl >/dev/null 2>&1 \
              || apt-get install -y --no-install-recommends upx >/dev/null 2>&1 \
              || true) \
          && rm -rf /var/lib/apt/lists/*; \
      fi; \
      if ! command -v upx >/dev/null 2>&1; then \
        UPX_VER="5.3.1"; \
        case "$(uname -m)" in \
          x86_64|amd64) UPX_ARCH="amd64"; UPX_SHA="a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad" ;; \
          aarch64|arm64) UPX_ARCH="arm64"; UPX_SHA="e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8" ;; \
          *) echo "ERROR: unsupported build architecture for UPX: $(uname -m)" >&2; exit 1 ;; \
        esac; \
        UPX_TGZ="/tmp/upx-${UPX_VER}-${UPX_ARCH}_linux.tar.xz"; \
        curl -fsSL "https://github.com/upx/upx/releases/download/v${UPX_VER}/upx-${UPX_VER}-${UPX_ARCH}_linux.tar.xz" -o "${UPX_TGZ}"; \
        echo "${UPX_SHA}  ${UPX_TGZ}" | sha256sum -c -; \
        tar -xJf "${UPX_TGZ}" -C /tmp "upx-${UPX_VER}-${UPX_ARCH}_linux/upx"; \
        install -m 0755 "/tmp/upx-${UPX_VER}-${UPX_ARCH}_linux/upx" /usr/local/bin/upx; \
        rm -rf "${UPX_TGZ}" "/tmp/upx-${UPX_VER}-${UPX_ARCH}_linux"; \
      fi; \
      bash ./scripts/fetch-snell.sh internal/agent/snell/bundled/bin; \
      BT="${BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"; \
      mkdir -p "/out/dl/agent/${VERSION}"; \
      CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags snell_bundled \
        -ldflags "-s -w -X zproxy/internal/buildinfo.Version=${VERSION} -X zproxy/internal/buildinfo.Commit=${COMMIT} -X zproxy/internal/buildinfo.BuildTime=${BT} -X zproxy/internal/release.PublicKeys=${RELEASE_PUBLIC_KEYS}" \
        -o "/out/dl/agent/${VERSION}/zproxy-agent-linux-amd64" ./cmd/agent; \
      CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags snell_bundled \
        -ldflags "-s -w -X zproxy/internal/buildinfo.Version=${VERSION} -X zproxy/internal/buildinfo.Commit=${COMMIT} -X zproxy/internal/buildinfo.BuildTime=${BT} -X zproxy/internal/release.PublicKeys=${RELEASE_PUBLIC_KEYS}" \
        -o "/out/dl/agent/${VERSION}/zproxy-agent-linux-arm64" ./cmd/agent; \
      go run ./cmd/zproxy-release manifest -version "${VERSION}" -dir "/out/dl/agent/${VERSION}"; \
      if [ -s /run/secrets/release_private_key ]; then \
        go run ./cmd/zproxy-release sign \
          -manifest "/out/dl/agent/${VERSION}/manifest.json" \
          -key-file /run/secrets/release_private_key; \
        if [ -n "${RELEASE_PUBLIC_KEYS}" ]; then \
          go run ./cmd/zproxy-release verify \
            -manifest "/out/dl/agent/${VERSION}/manifest.json" \
            -sig "/out/dl/agent/${VERSION}/manifest.json.sig" \
            -pub "${RELEASE_PUBLIC_KEYS}"; \
        fi; \
      fi; \
    fi

# 在构建机原生架构上按目标架构交叉编译 zproxy-master，避免 QEMU 模拟编译 Go。
FROM --platform=$BUILDPLATFORM agent-builder AS master-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=""
ARG RELEASE_PUBLIC_KEYS=""
RUN BT="${BUILD_TIME:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}" && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags "-s -w -X zproxy/internal/buildinfo.Version=${VERSION} -X zproxy/internal/buildinfo.Commit=${COMMIT} -X zproxy/internal/buildinfo.BuildTime=${BT} -X zproxy/internal/release.PublicKeys=${RELEASE_PUBLIC_KEYS}" \
    -o /out/zproxy-master ./cmd/master

FROM --platform=$BUILDPLATFORM alpine:3.21 AS ipgeo-fetcher
RUN apk add --no-cache curl gzip coreutils
WORKDIR /work
COPY scripts/fetch-ipgeo.sh ./scripts/fetch-ipgeo.sh
COPY internal/master/ipgeo/checksums.txt ./internal/master/ipgeo/checksums.txt
RUN sh ./scripts/fetch-ipgeo.sh /out/ipgeo /work/internal/master/ipgeo/checksums.txt

FROM nginx:1.27.5-alpine
RUN apk add --no-cache tini ca-certificates tzdata su-exec \
    && addgroup -g 10001 -S zproxy \
    && adduser -u 10001 -S -G zproxy -H -s /sbin/nologin zproxy \
    && mkdir -p /usr/share/zproxy/web /usr/share/zproxy/ipgeo /var/lib/zproxy /etc/zproxy /run/zproxy \
    && chown -R 10001:10001 /var/lib/zproxy

COPY --from=web-builder /src/web/dist /usr/share/zproxy/web
COPY --from=ipgeo-fetcher /out/ipgeo /usr/share/zproxy/ipgeo
COPY --from=agent-builder /out/dl/agent /usr/share/zproxy/dl/agent
COPY --from=master-builder /out/zproxy-master /usr/local/bin/zproxy-master
COPY deploy/docker/nginx.conf.template /etc/zproxy/nginx.conf.template
COPY deploy/docker/entrypoint.sh /usr/local/bin/zproxy-entrypoint
RUN chmod 0755 /usr/local/bin/zproxy-master /usr/local/bin/zproxy-entrypoint

VOLUME ["/var/lib/zproxy"]
EXPOSE 8080
STOPSIGNAL SIGTERM

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/zproxy-entrypoint"]
