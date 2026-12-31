ARG ALPINE=alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
FROM ${ALPINE} AS targetroot
FROM --platform=$BUILDPLATFORM ${ALPINE} AS packages
COPY --from=targetroot / /rootfs/
RUN test "$(cat /rootfs/etc/apk/arch)" = aarch64 && \
    apk --root /rootfs --arch aarch64 --no-cache --no-scripts add iproute2-minimal=7.3.0-r0 && \
    apk --root /rootfs --arch aarch64 info -v iproute2-minimal
FROM scratch AS runtime
COPY --from=packages /rootfs/ /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

ARG VERSION
ARG REVISION
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/Asofwar/Protocol-alpha"
COPY --chmod=0755 alpha /usr/local/bin/alpha
COPY --chmod=0755 start.sh /usr/local/bin/alpha-start
COPY --chmod=0644 LICENSE-MIT LICENSE-APACHE /usr/share/licenses/alpha/
STOPSIGNAL SIGTERM
WORKDIR /etc/alpha

FROM runtime AS client
ENTRYPOINT ["/usr/local/bin/alpha-start","client"]

FROM runtime AS server
ENTRYPOINT ["/usr/local/bin/alpha-start","server"]
