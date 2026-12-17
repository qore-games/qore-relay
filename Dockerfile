FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p qore-relay \
    && install -D target/release/qore-relay /out/qore-relay \
    && mkdir -p /out/data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/qore-relay /usr/local/bin/qore-relay
COPY --from=build --chown=65532:65532 /out/data /data
# The certificate and the cache live in /data; a relay.toml there is read when present (QORE_RELAY_* work too).
WORKDIR /data
ENV QORE_RELAY_DATA_DIR=/data
VOLUME /data
EXPOSE 4433/udp 25565/tcp 80/tcp 24500-24599/udp
USER nonroot
ENTRYPOINT ["/usr/local/bin/qore-relay"]
