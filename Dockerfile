# syntax=docker/dockerfile:1
# The restore check as a container image you build yourself: it has its own PostgreSQL server and
# client binaries, so it needs no docker inside and no PostgreSQL on the machine.
#
#   docker build -t restore-check:17 .
#   docker build --build-arg POSTGRES_MAJOR=18 \
#     --build-arg POSTGRES_IMAGE=postgres:18-trixie@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579 \
#     -t restore-check:18 .
#   (19: postgres:19-trixie@sha256:f8f9045d6c44914ba11f543c384de341695e210d2af440c6b82a409de20a80c6)
#
# Then, with your backup in the current directory:
#   docker run --rm --network none -v "$PWD:/work" restore-check:17 backup.dump
#
# One image per PostgreSQL major: it restores backups from that major or older. Another major needs
# its own POSTGRES_IMAGE as well; the build stops if the image is not that major.
#
# Both base images are pinned by digest (the multi-platform index). The tag before the @ is for
# readers: Docker pulls by the digest alone. To refresh, read each tag's current index digest (the
# "Digest:" line of `docker buildx imagetools inspect node:22-trixie-slim`) and change it here.
ARG POSTGRES_MAJOR=17
ARG NODE_IMAGE=node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1
ARG POSTGRES_IMAGE=postgres:17-trixie@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9

FROM ${NODE_IMAGE} AS build
WORKDIR /src
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund --loglevel=error
COPY src ./src
RUN node node_modules/typescript/bin/tsc -p tsconfig.json --rootDir . --outDir build && test -f build/src/cli.js
# Runtime: the compiled CLI and its one dependency (pg), nothing else.
RUN mkdir -p /out && cp package.json package-lock.json /out/ \
 && cd /out && npm ci --omit=dev --ignore-scripts --no-audit --no-fund --loglevel=error \
 && mkdir -p /out/build && cp -R /src/build/src /out/build/src
COPY LICENSE NOTICE THIRD-PARTY-NOTICES /out/
RUN install -D -m 0644 /usr/local/LICENSE /out/third-party/node/LICENSE
# Every runtime package must be exactly the lockfile's, each with a licence text: its own, or the one
# supplied in third-party/npm/ for a package that ships none (pg-types, pgpass).
COPY third-party/npm/ /out/third-party/npm/
COPY check-licences.mjs /tmp/check-licences.mjs
RUN node /tmp/check-licences.mjs /out /out/third-party/npm

FROM ${POSTGRES_IMAGE}
ARG POSTGRES_MAJOR
LABEL org.opencontainers.image.licenses="Apache-2.0"
RUN if [ ! -x "/usr/lib/postgresql/${POSTGRES_MAJOR}/bin/postgres" ]; then \
      echo "POSTGRES_IMAGE is not PostgreSQL ${POSTGRES_MAJOR}: pass a postgres:${POSTGRES_MAJOR} image too" >&2; exit 1; \
    fi
# gosu and the docker-library entry points are never used (this image has its own entry point and
# starts no root process), so they are removed. What is left of the base image is listed, package by
# package, in third-party/debian-packages.txt.
RUN rm -f /usr/local/bin/gosu /usr/local/bin/docker-entrypoint.sh /usr/local/bin/docker-ensure-initdb.sh \
    /usr/local/bin/docker-enforce-initdb.sh \
 && rmdir /docker-entrypoint-initdb.d \
 && install -d /opt/restore-check/third-party \
 && dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n' \
    | sort > /opt/restore-check/third-party/debian-packages.txt
COPY --from=build /usr/local/bin/node /usr/local/bin/node
COPY --from=build /out /opt/restore-check
COPY --chmod=0755 entrypoint.sh /usr/local/bin/kryptlox-restore-check
# The throwaway server runs from this image's own binaries, as the image's unprivileged postgres
# account; nothing in the image runs as root. `--user "$(id -u)"` also works (entrypoint.sh).
ENV RESTORE_CHECK_TARGET=local \
    RESTORE_CHECK_PG_BINDIR=/usr/lib/postgresql/${POSTGRES_MAJOR}/bin \
    PATH=/usr/lib/postgresql/${POSTGRES_MAJOR}/bin:$PATH
RUN install -d -m 1777 /work
USER postgres
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/kryptlox-restore-check"]
