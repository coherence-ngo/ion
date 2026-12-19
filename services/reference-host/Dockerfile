# syntax=docker/dockerfile:1.7

ARG RUST_BASE_IMAGE=rust:1.85-bookworm
ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim

FROM ${RUST_BASE_IMAGE} AS build
WORKDIR /src

# `ion-core` inherits its locked workspace package/dependency values. The
# deployment supplies only that crate as the named `ion-core` context; it does
# not send the repository, .git directory, other crates, or unrelated apps.
COPY docker-workspace.Cargo.toml Cargo.toml
COPY --from=ion-core . ./crates/ion-core
COPY Cargo.toml Cargo.lock ./services/reference-host/
COPY src ./services/reference-host/src
RUN cargo build --release --locked --manifest-path services/reference-host/Cargo.toml

FROM ${RUNTIME_BASE_IMAGE} AS runtime
ARG ION_RELEASE_VERSION=0.1.0-alpha.1
ARG ION_SOURCE_REVISION=unrecorded
ARG ION_BUILD_CONTEXT_SHA256=unrecorded
LABEL org.opencontainers.image.title="Ion Community Pilot reference provider" \
      org.opencontainers.image.description="Provisional, replaceable Ion provider role; not Ion Core or a Gate pass" \
      org.opencontainers.image.version="${ION_RELEASE_VERSION}" \
      org.opencontainers.image.revision="${ION_SOURCE_REVISION}" \
      org.ion.build-context.sha256="${ION_BUILD_CONTEXT_SHA256}" \
      org.opencontainers.image.source="https://ion.ngo" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 ion \
    && useradd --uid 65532 --gid 65532 --system --no-create-home ion \
    && install --directory --owner=65532 --group=65532 --mode=0700 /var/lib/ion-reference

COPY --from=build --chmod=0555 /src/services/reference-host/target/release/ion-reference-host /usr/local/bin/ion-reference-host

USER 65532:65532
ENV ION_REFERENCE_LISTEN=0.0.0.0:8080
ENV ION_REFERENCE_DATA=/var/lib/ion-reference
VOLUME ["/var/lib/ion-reference"]
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=4 \
  CMD ["curl", "--fail", "--silent", "--show-error", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["ion-reference-host"]
