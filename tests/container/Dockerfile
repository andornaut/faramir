ARG NODE_VERSION=26.15.1
ARG GO_VERSION
FROM node:${NODE_VERSION} AS node
FROM golang:${GO_VERSION}
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
COPY --from=golangci/golangci-lint:v2.16.0 /usr/bin/golangci-lint /usr/local/bin/golangci-lint
COPY --from=koalaman/shellcheck:v0.12.0 /bin/shellcheck /usr/local/bin/shellcheck
COPY --from=goreleaser/goreleaser:v2.20.6 /usr/bin/goreleaser /usr/local/bin/goreleaser
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && groupadd -g 19001 tester \
    && useradd -u 19001 -g tester -m tester \
    && mkdir -p /out /cache /go/pkg/mod \
    && chown tester:tester /out /cache /go/pkg/mod
COPY tests/container/check /opt/check/run
RUN chmod 0755 /opt/check/run
