FROM scratch

ARG VERSION

LABEL org.opencontainers.image.title="OpenSCM Proxy" \
      org.opencontainers.image.description="Relays the OpenSCM agents of a network zone to the OpenSCM server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.vendor="OpenSCM" \
      org.opencontainers.image.url="https://openscm.io" \
      org.opencontainers.image.documentation="https://openscm.io/guide/proxies/" \
      org.opencontainers.image.source="https://github.com/easysysio/OpenSCM" \
      org.opencontainers.image.licenses="FSL-1.1-ALv2"

# Binary is staged at the build context root by the CI workflow. It carries
# its own public CA roots (webpki-roots), so the image needs no CA bundle.
COPY scmproxy /usr/bin/scmproxy

# Runs as user 65532 ("nonroot"). FROM scratch has no shell to mkdir/chown,
# so the CI workflow stages the empty state folder under rootfs/ and it is
# copied in owned by that user; a new named volume takes this ownership.
COPY --chown=65532:65532 rootfs/ /
USER 65532:65532

# Tells the server this proxy is upgraded by pulling a new image: it shows
# "update the image" instead of an Upgrade button (1.2.1).
ENV SCMPROXY_UPGRADE=container

# The config is mounted read-only at /etc/openscm/scmproxy.config (see
# docker-compose.yml); it needs at least [server] url.
EXPOSE 8443

VOLUME ["/var/lib/openscm/scmproxy"]

CMD ["/usr/bin/scmproxy"]
