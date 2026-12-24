# syntax=docker/dockerfile:1
#
# Static musl binary (mimalloc allocator) on an empty `scratch` image, running
# as an unprivileged user. Base images are pinned by digest; dependencies are
# locked (`--locked`) and cached in their own layer with cargo-chef.
#
# Linked with the toolchain's lld through release/ordered-gcc, which puts the
# functions of release/hot-functions.txt next to each other: only their place
# changes, never their code. Build arguments, for the workflows only:
#   PROFILE_GENERATE=1  an instrumented binary that writes which functions ran
#                       (never released: release.yml refuses it on main and tags)
#   HOT_FUNCTIONS=/dev/null  no list: lld alone, for the comparison
#   LINKER=cc           the toolchain's default linker, for the comparison
#   STRIP=false         keep the symbols, for the comparison

ARG CHEF_IMAGE=lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine@sha256:315132933502dc191eeb673883ed3d8ea89828d03f614c60b4fd7c1044c24620

FROM ${CHEF_IMAGE} AS chef
WORKDIR /build

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
ARG PROFILE_GENERATE=
ARG LINKER=/build/release/ordered-gcc
ARG STRIP=true
# CFLAGS: ring builds its C and assembler parts with debug information, which this image's
# assembler compresses, and the toolchain's lld (built without zlib) refuses compressed sections
# even when it is to drop them.
ENV CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0 \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=${LINKER} \
    CARGO_PROFILE_RELEASE_STRIP=${STRIP} \
    CFLAGS=-gz=none \
    RUSTFLAGS=${PROFILE_GENERATE:+-Cprofile-generate=/var/lib/oxarium-profile}
# The linker before the dependencies (the list comes with the sources, so that a
# new list does not rebuild them).
COPY release/ordered-gcc release/symbol-paths release/
COPY --from=planner /build/recipe.json recipe.json
# oxa-rollup is a path dependency outside this workspace, so chef's recipe lacks it.
COPY analytics/rollup analytics/rollup
# Dependencies only: this layer is reused until Cargo.toml/Cargo.lock change.
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY . .
# Read by release/ordered-gcc (empty: release/hot-functions.txt). Declared here, so that another
# value does not rebuild the dependencies.
ARG HOT_FUNCTIONS=
# With release/ordered-gcc the program must have been linked by lld (its .comment says
# "Linker: LLD", and lld adds a section .relro_padding). A program that cc linked means that the
# wrapper did not recognise it: that fails the build instead of passing for an ordered one.
RUN cargo build --release --locked --bin oxarium-backend \
 && mkdir -p /out \
 && cp target/release/oxarium-backend /out/oxarium-backend \
 && if [ "$LINKER" = /build/release/ordered-gcc ]; then \
      case "$(readelf -W -S -p .comment /out/oxarium-backend 2>&1)" in \
      *"Linker: LLD"* | *.relro_padding*) ;; \
      *) echo "oxarium-backend was not linked by release/ordered-gcc's lld" >&2; exit 1 ;; \
      esac; \
    fi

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
