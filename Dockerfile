# syntax=docker/dockerfile:1
#
# Static musl binary (mimalloc allocator) on an empty `scratch` image, running
# as an unprivileged user. Base images are pinned by digest; dependencies are
# locked (`--locked`) and cached in their own layer with cargo-chef.

ARG CHEF_IMAGE=lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine@sha256:315132933502dc191eeb673883ed3d8ea89828d03f614c60b4fd7c1044c24620

FROM ${CHEF_IMAGE} AS chef
WORKDIR /build

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
# `release` (cloud) or `release-selfhost` (built for size, Cargo.toml).
ARG PROFILE=release
ENV CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0
COPY --from=planner /build/recipe.json recipe.json
# oxa-rollup is a path dependency outside this workspace, so chef's recipe lacks it.
COPY analytics/rollup analytics/rollup
# Dependencies only: this layer is reused until Cargo.toml/Cargo.lock change.
RUN cargo chef cook --profile "$PROFILE" --locked --recipe-path recipe.json
COPY . .
RUN cargo build --profile "$PROFILE" --locked --bin oxarium-backend \
 && mkdir -p /out \
 && cp "target/$PROFILE/oxarium-backend" /out/oxarium-backend

FROM scratch
COPY --from=builder /out/oxarium-backend /oxarium-backend
COPY LICENSE THIRD-PARTY-NOTICES.md /
USER 65532:65532
ENV BIND_ADDR=0.0.0.0:8080 \
    AGENT_BIND_ADDR=0.0.0.0:8443 \
    LOG_FORMAT=json \
    MIMALLOC_PURGE_DELAY=0
# MIMALLOC_PURGE_DELAY=0: freed memory goes back to the system at once; under
# 2 000 ev/s the first minute peaked at 41.6 MiB PSS instead of 51 (order 27).
# 8080: public API (HTTP; terminate TLS in front). 8443: agent listener (TLS 1.3, mTLS).
EXPOSE 8080 8443
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 CMD ["/oxarium-backend", "healthcheck"]
ENTRYPOINT ["/oxarium-backend"]
CMD ["serve"]
