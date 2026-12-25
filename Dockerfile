# syntax=docker/dockerfile:1
# A static binary on an empty base: no shell, no package manager, nothing to patch.
#
#   docker build -t nginr .

FROM rust:1-alpine AS build
ARG TARGETARCH
RUN apk add --no-cache musl-dev gcc g++ make cmake perl linux-headers
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && install -Dm755 target/release/nginr /out/$TARGETARCH/nginr

# Only the binary, by architecture. The release workflow puts prebuilt ones in its place.
FROM scratch AS build-output
COPY --from=build /out /

FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/svviitzerland/nginr" \
      org.opencontainers.image.description="Fast as nginx. Easy as Caddy. Secure by default. Fluent in AI." \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build-output /$TARGETARCH/nginr /usr/local/bin/nginr
COPY docker/Nginrfile /etc/nginr/Nginrfile
COPY docker/index.html /srv/index.html
# certificates and the ACME account live here: mount a volume
COPY --chown=65532:65532 docker/data /data
ENV NGINR_CONFIG=/etc/nginr/Nginrfile NGINR_DATA=/data
WORKDIR /srv
USER 65532:65532
EXPOSE 80 443 443/udp
VOLUME /data
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["/usr/local/bin/nginr", "health"]
ENTRYPOINT ["/usr/local/bin/nginr"]
CMD ["run"]
