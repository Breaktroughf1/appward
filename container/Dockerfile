# appward container image. Built by .github/workflows/container.yml from the
# Sigstore-verified release archives; nothing is compiled here.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETOS
ARG TARGETARCH
COPY dist/${TARGETOS}_${TARGETARCH}/appward /usr/local/bin/appward

LABEL org.opencontainers.image.title="appward" \
      org.opencontainers.image.description="Find the keys and backends shipped inside web, Android and iOS apps, and what each one can reach" \
      org.opencontainers.image.source="https://github.com/Breaktroughf1/appward" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /src
ENTRYPOINT ["/usr/local/bin/appward"]
CMD ["--help"]
