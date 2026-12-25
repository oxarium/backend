# syntax=docker/dockerfile:1
#
# oxa-data: a static musl binary (mimalloc) on an empty `scratch` image, running as an unprivileged
# user: no shell, no package, nothing but the program and its licences. Built only by CI
# (backend/.github/workflows/release.yml, job `data`).

ARG RUST_IMAGE=lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine@sha256:315132933502dc191eeb673883ed3d8ea89828d03f614c60b4fd7c1044c24620

FROM ${RUST_IMAGE} AS builder
ENV CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked --bin oxa-data \
 && mkdir -p /out \
 && cp target/release/oxa-data /out/oxa-data

FROM scratch
COPY --from=builder /out/oxa-data /oxa-data
COPY THIRD-PARTY-NOTICES.md /
USER 65532:65532
# Memory that is free goes back to the system, so that after a flood of large requests there is room for
# the next (tests/attack.rs measures it with these settings): at once, and the allocator looks for free
# pages, also those that another thread emptied, ten times as often as it does by itself. A page that was
# full does not go back to its thread while that has another one: whoever empties it gives it back.
ENV MIMALLOC_PURGE_DELAY=0 MIMALLOC_GENERIC_COLLECT=1000 MIMALLOC_PAGE_MAX_RECLAIM=0
EXPOSE 8080
ENTRYPOINT ["/oxa-data"]
