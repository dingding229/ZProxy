# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-bookworm AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# 在构建机原生架构上一次性交叉编译两套 Agent 二进制并生成（可选签名）manifest，
# 多平台构建（linux/amd64,linux/arm64）共享该阶段缓存，避免重复编译并保证产物逐字节一致。
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS agent-builder
ARG VERSION=dev
ARG RELEASE_PUBLIC_KEYS=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
COPY deploy/embed.go ./deploy/embed.go
COPY deploy/agent/zproxy-agent.service ./deploy/agent/zproxy-agent.service
COPY deploy/agent/zproxy-agent.openrc ./deploy/agent/zproxy-agent.openrc
RUN --mount=type=secret,id=release_private_key,target=/run/secrets/release_private_key \
    mkdir -p /out/dl/agent/${VERSION} \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags "-s -w -X zproxy/internal/buildinfo.Version=${VERSION} -X zproxy/internal/release.PublicKeys=${RELEASE_PUBLIC_KEYS}" \
    -o /out/dl/agent/${VERSION}/zproxy-agent-linux-amd64 ./cmd/agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
    -ldflags "-s -w -X zproxy/internal/buildinfo.Version=${VERSION} -X zproxy/internal/release.PublicKeys=${RELEASE_PUBLIC_KEYS}" \
    -o /out/dl/agent/${VERSION}/zproxy-agent-linux-arm64 ./cmd/agent \
 && go run ./cmd/zproxy-release manifest -version "${VERSION}" -dir "/out/dl/agent/${VERSION}" \
 && if [ -s /run/secrets/release_private_key ]; then \
      go run ./cmd/zproxy-release sign \
        -manifest "/out/dl/agent/${VERSION}/manifest.json" \
        -key-file /run/secrets/release_private_key \
      && if [ -n "${RELEASE_PUBLIC_KEYS}" ]; then \
           go run ./cmd/zproxy-release verify \
             -manifest "/out/dl/agent/${VERSION}/manifest.json" \
             -sig "/out/dl/agent/${VERSION}/manifest.json.sig" \
             -pub "${RELEASE_PUBLIC_KEYS}"; \
         fi; \
    fi

# 在构建机原生架构上按目标架构交叉编译 zproxy-master，避免 QEMU 模拟编译 Go。
FROM --platform=$BUILDPLATFORM agent-builder AS master-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG RELEASE_PUBLIC_KEYS=""
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags "-s -w -X zproxy/internal/buildinfo.Version=${VERSION} -X zproxy/internal/release.PublicKeys=${RELEASE_PUBLIC_KEYS}" \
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
