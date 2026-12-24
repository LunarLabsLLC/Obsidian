FROM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS build
ENV CARGO_PROFILE_RELEASE_STRIP=symbols
WORKDIR /src
ARG CACHE_SCOPE=local
ARG TARGETARCH
ARG OBSIDIAN_VERSION=
COPY . .
RUN --mount=type=cache,id=obsidian-${CACHE_SCOPE}-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=obsidian-${CACHE_SCOPE}-target-${TARGETARCH},target=/src/target,sharing=locked \
    OBSIDIAN_VERSION="$OBSIDIAN_VERSION" cargo build --release --locked --features s3 -p obsidian-server \
    && install -D -m 0755 target/release/obsidian-server /out/obsidian-server \
    && install -d -m 0700 -o 65532 -g 65532 /out/data \
    && case "${TARGETARCH:-}" in \
        amd64) gnu_arch=x86_64 ;; \
        arm64) gnu_arch=aarch64 ;; \
        *) gnu_arch="$(uname -m)" ;; \
       esac \
    && libgcc="/usr/lib/${gnu_arch}-linux-gnu/libgcc_s.so.1" \
    && install -D -m 0644 "$libgcc" "/out/root$libgcc"

FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
COPY --from=build /out/root/ /
COPY --from=build /out/obsidian-server /usr/local/bin/obsidian-server
COPY --from=build --chown=65532:65532 /out/data /data
ENV OBSIDIAN_DATA_DIR=/data \
    OBSIDIAN_LISTEN=0.0.0.0:8080
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/obsidian-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/obsidian-server"]
