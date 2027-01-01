FROM casjaysdev/go:latest AS builder

ARG TARGETARCH
ARG VERSION=devel
ARG BUILD_EPOCH=0
ARG COMMIT_ID=N/A
ARG OFFICIAL_SITE=
ARG INTERNAL_NAME=dict
ARG INTERNAL_ORG=apimgr

WORKDIR /app
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build \
    -buildvcs=false -trimpath \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}' -X 'main.InternalName=${INTERNAL_NAME}' -X 'main.InternalOrg=${INTERNAL_ORG}'" \
    -o /app/binary/dict ./src

FROM alpine:latest

ARG VERSION=devel
ARG BUILD_EPOCH=0
ARG COMMIT_ID=N/A

RUN apk upgrade --no-cache && apk add --no-cache bash curl tini tor i2pd tzdata ca-certificates
COPY --from=builder /app/binary/dict /usr/local/bin/dict
COPY docker/rootfs/ /
COPY docker/Dockerfile /root/Dockerfile
RUN chmod 755 /usr/local/bin/dict /usr/local/bin/entrypoint.sh

ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

EXPOSE 80/tcp 2628/tcp
STOPSIGNAL SIGRTMIN+3
HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
    CMD /usr/local/bin/dict --status || exit 1
ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
