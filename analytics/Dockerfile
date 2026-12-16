# syntax=docker/dockerfile:1
#
# oxa-analytics: a static musl binary on an empty `scratch` image, linked
# against DuckDB's released static libraries for musl (fetched and checked by
# SHA-256 in scripts/duckdb-lib.sh; DuckDB is never compiled here). Built only
# by CI (backend/.github/workflows/release.yml, job `analytics`).

ARG RUST_IMAGE=lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine@sha256:315132933502dc191eeb673883ed3d8ea89828d03f614c60b4fd7c1044c24620

FROM ${RUST_IMAGE} AS builder
# g++ brings the static C++ runtime (libstdc++.a) DuckDB's library needs.
RUN apk add --no-cache g++ curl \
 && test -f "$(g++ -print-file-name=libstdc++.a)"
ENV CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0
WORKDIR /build
COPY scripts scripts
RUN scripts/duckdb-lib.sh musl > duckdb.env
COPY Cargo.toml Cargo.lock build.rs ./
COPY src src
COPY rollup rollup
RUN set -a && . ./duckdb.env && set +a \
 && cargo build --release --locked --bin oxa-analytics \
 && mkdir -p /out \
 && cp target/release/oxa-analytics /out/oxa-analytics

# The volumes' directories, owned by the image's user: an empty named volume takes
# its owner from the image, so /data and the socket directory are writable.
FROM ${RUST_IMAGE} AS dirs
RUN mkdir -p /out/data /out/run/oxarium && chown -R 65532:65532 /out/data /out/run

FROM scratch
COPY --from=dirs /out/ /
COPY --from=builder /out/oxa-analytics /oxa-analytics
COPY THIRD-PARTY-NOTICES.md /THIRD-PARTY-NOTICES.md
USER 65532:65532
# TCP needs the shard's token: mount it at OXA_ANALYTICS_TOKEN_FILE.
ENV OXA_ANALYTICS_LISTEN=tcp:0.0.0.0:8700 \
    OXA_ANALYTICS_TOKEN_FILE=/run/secrets/oxa-analytics-token \
    OXA_ANALYTICS_DATA_DIR=/data \
    MIMALLOC_PURGE_DELAY=0
VOLUME /data /run/oxarium
EXPOSE 8700
ENTRYPOINT ["/oxa-analytics"]
