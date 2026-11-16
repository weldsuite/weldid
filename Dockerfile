# syntax=docker/dockerfile:1.20
#
# The `weldid` image: one Rust binary on distroless, run as nonroot (uid
# 65532), for linux/amd64 and linux/arm64. The build stages run on the build
# machine's own platform and cross-compile for the target, so an arm64 image
# never builds under emulation (the same approach as the weldsuite image,
# weldsuite/rust/Dockerfile).
#
#   docker build -t weldid:dev .
#   docker buildx build --platform linux/amd64,linux/arm64 -t weldid:dev .
#   docker run --rm -v "$PWD/weldid.toml:/etc/weldid/weldid.toml:ro" \
#     --env-file .env -p 8080:8080 -p 9090:9090 weldid:dev
#
# The command defaults to `serve --config /etc/weldid/weldid.toml`; the Helm
# chart mounts that file from a ConfigMap. Other commands:
#   docker run --rm … weldid:dev migrate --config /etc/weldid/weldid.toml
#   docker run --rm … weldid:dev check-config --config /etc/weldid/weldid.toml
#
# Layers, so a source change doesn't rebuild the dependencies:
#   tools    cargo-chef and cargo-auditable (rebuilt only when their pins move)
#   planner  the dependency recipe (cargo-chef), from the manifests
#   build    the dependencies (cached while Cargo.toml/Cargo.lock don't
#            change), then the workspace itself
# .dockerignore keeps the context to what the build reads.

ARG RUST_VERSION=1.99.1

# ── Build tools, for the build machine ──────────────────────────────────────
FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-slim-bookworm AS tools
# cargo-auditable embeds the dependency list in the binary, so `cargo audit
# bin` and syft (the release SBOM) see every crate that is in it.
ARG CARGO_CHEF_VERSION=0.1.78
ARG CARGO_AUDITABLE_VERSION=0.7.7
WORKDIR /src
# The pinned toolchain (with the components it lists), installed once here.
COPY rust-toolchain.toml ./
RUN set -eux; \
    cargo install --locked cargo-chef --version "${CARGO_CHEF_VERSION}"; \
    cargo install --locked cargo-auditable --version "${CARGO_AUDITABLE_VERSION}"; \
    rm -rf /usr/local/cargo/registry

# ── The dependency recipe ───────────────────────────────────────────────────
FROM tools AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ── The binary, cross-compiled for the target platform ──────────────────────
FROM tools AS build
ARG TARGETARCH
# The target triple, and a cross C toolchain when the target isn't the build
# machine's own (aws-lc and ring compile C).
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-gnu > /rust-target; native=x86_64; pkgs="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
      arm64) echo aarch64-unknown-linux-gnu > /rust-target; native=aarch64; pkgs="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
      *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$(uname -m)" != "$native" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends $pkgs; \
      rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$(cat /rust-target)"
# Debian ships the triple-prefixed compilers natively too, so these hold for
# native and cross builds alike.
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar \
    CARGO_TERM_COLOR=never
# sqlx's query macros read the checked-in .sqlx/ data, never a database.
ENV SQLX_OFFLINE=true
# The dependencies alone: this layer stays cached until the recipe changes.
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --target "$(cat /rust-target)" -p weldid --recipe-path recipe.json
# Then the workspace.
COPY . .
RUN set -eux; \
    target="$(cat /rust-target)"; \
    cargo auditable build --release --locked -p weldid --target "$target"; \
    install -D -m 0755 "target/$target/release/weldid" /out/weldid

# ── Runtime ─────────────────────────────────────────────────────────────────
# glibc, libgcc, CA certificates and tzdata; no shell, no package manager;
# /etc/passwd has nonroot (65532). The last stage, so a build without
# --target makes this image.
FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.title="weldid" \
      org.opencontainers.image.description="WeldID, WeldSuite's OpenID Connect provider" \
      org.opencontainers.image.source="https://github.com/weldsuite/weldid" \
      org.opencontainers.image.url="https://github.com/weldsuite/weldid" \
      org.opencontainers.image.vendor="WeldSuite" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/weldid /usr/local/bin/weldid
USER 65532:65532
# 8080: the public listener (OIDC, sign-in, account, admin API; Host-checked).
# 9090: the ops listener (/healthz, /readyz, /metrics; never behind an ingress).
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/weldid"]
CMD ["serve", "--config", "/etc/weldid/weldid.toml"]
