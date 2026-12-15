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
RUN set -a && . ./duckdb.env && set +a \
 && cargo build --release --locked --bin oxa-analytics \
 && mkdir -p /out \
 && cp target/release/oxa-analytics /out/oxa-analytics

FROM scratch
COPY --from=builder /out/oxa-analytics /oxa-analytics
USER 65532:65532
# TCP needs the shard's token: mount it at OXA_ANALYTICS_TOKEN_FILE.
ENV OXA_ANALYTICS_LISTEN=tcp:0.0.0.0:8700 \
    OXA_ANALYTICS_TOKEN_FILE=/run/secrets/oxa-analytics-token \
    OXA_ANALYTICS_DATA_DIR=/data
VOLUME /data
EXPOSE 8700
ENTRYPOINT ["/oxa-analytics"]
