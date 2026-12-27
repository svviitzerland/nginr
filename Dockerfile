# syntax=docker/dockerfile:1
# A static binary on an empty base: no shell, no package manager, nothing to patch.
#
#   docker build -t nginr .

# What a busy server uses, for a build that puts it close together. Releases have it, see
# `.github/scripts/build.sh`. Without it all works the same, only slower.
FROM scratch AS profile

FROM rust:1-alpine AS build
ARG TARGETARCH
RUN apk add --no-cache musl-dev gcc g++ make cmake perl linux-headers
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY src src
# makes a build that counts what is used
ARG COUNT
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    --mount=type=bind,from=profile,target=/profile \
    if [ -f /profile/nginr.profdata ]; then \
        export RUSTFLAGS=-Cprofile-use=/profile/nginr.profdata; \
    elif [ -n "$COUNT" ]; then \
        export RUSTFLAGS=-Cprofile-generate=/tmp/counts; \
    fi \
    && export CARGO_TERM_VERBOSE=${RUSTFLAGS:+true} \
    && if [ -z "$CARGO_TERM_VERBOSE" ]; then unset CARGO_TERM_VERBOSE; fi \
    && cargo build --release --locked \
    && install -Dm755 target/release/nginr /out/$TARGETARCH/nginr

# Only the binary, by architecture. The release workflow puts prebuilt ones in its place.
FROM scratch AS build-output
COPY --from=build /out /

FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/svviitzerland/nginr" \
      org.opencontainers.image.description="An extremely fast web server, reverse proxy, load balancer and AI gateway, all in one. Written in Rust." \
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
