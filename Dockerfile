# syntax=docker/dockerfile:1

ARG FEDORA_VERSION=45
ARG SUPERVISOR_VERSION=dev
ARG TRANSMISSION_VERSION=4.1.5
ARG TRANSMISSION_URL=https://github.com/transmission/transmission/releases/download/4.1.5/transmission-4.1.5.tar.xz
ARG TRANSMISSION_SHA256=187b86e72850fad36d0cc29ec8a7e7983668c497c674c09247be881efe386105
ARG FLOOD_VERSION=1.0.1
ARG FLOOD_URL=https://github.com/johman10/flood-for-transmission/releases/download/v1.0.1/flood-for-transmission.tar.gz
ARG FLOOD_SHA256=0797c3d7c081665bfa876cbc78938204e1c811d5e1d09a3cb7040f365c19aa27
ARG FLOOD_REVISION=6d6c6fda7a507c864085d3c159ca6fe2886de06d
ARG FLOOD_LICENSE_URL=https://raw.githubusercontent.com/johman10/flood-for-transmission/6d6c6fda7a507c864085d3c159ca6fe2886de06d/LICENSE
ARG FLOOD_LICENSE_SHA256=3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
ARG TRANSMISSIONIC_VERSION=1.10.37
ARG TRANSMISSIONIC_URL=https://github.com/lostinfuture/transmissionic/releases/download/v1.10.37/Transmissionic-webui-v1.10.37.zip
ARG TRANSMISSIONIC_SHA256=4ab6301492b92c0378067e8362a6358c19062b8ba4ad61361156c8757466cf31
ARG TRANSMISSIONIC_REVISION=b54946e32c83ae89a20558591d61dc5bf388b167
ARG WINDSCRIBE_VERSION=2.26.7

FROM fedora:${FEDORA_VERSION} AS transmission-src
ARG TRANSMISSION_URL TRANSMISSION_SHA256
RUN dnf -y --setopt=install_weak_deps=False install ca-certificates curl tar xz \
    && curl -fsSL -o /tmp/transmission.tar.xz "${TRANSMISSION_URL}" \
    && echo "${TRANSMISSION_SHA256}  /tmp/transmission.tar.xz" | sha256sum -c \
    && mkdir -p /src \
    && tar -xJf /tmp/transmission.tar.xz -C /src --strip-components=1 \
    && rm /tmp/transmission.tar.xz \
    && dnf clean all

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie AS supervisor
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG SUPERVISOR_VERSION
ARG TRANSMISSION_VERSION
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOTOOLCHAIN=local GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
        go build -trimpath -ldflags "-s -w -X main.version=${SUPERVISOR_VERSION} -X main.transmission=${TRANSMISSION_VERSION}" \
        -o /out/ws-supervisor ./cmd/ws-supervisor

FROM --platform=$BUILDPLATFORM fedora:${FEDORA_VERSION} AS windscribe-rpm
ARG TARGETARCH
ARG WINDSCRIBE_VERSION=2.26.7
RUN dnf -y --setopt=install_weak_deps=False install ca-certificates python3 \
    && dnf clean all
COPY scripts/fetch-windscribe-rpm.py /opt/ws-build/fetch-windscribe-rpm.py
ADD https://github.com/Windscribe/Desktop-App/releases.atom /tmp/windscribe-releases.atom
RUN python3 /opt/ws-build/fetch-windscribe-rpm.py \
        --atom /tmp/windscribe-releases.atom \
        --arch "${TARGETARCH}" \
        --version "${WINDSCRIBE_VERSION}" \
        --out /out

FROM fedora:${FEDORA_VERSION} AS transmission-build
RUN dnf -y --setopt=install_weak_deps=False upgrade \
    && dnf -y --setopt=install_weak_deps=False install \
        gcc gcc-c++ cmake ninja-build pkgconf-pkg-config \
        openssl-devel libcurl-devel libevent-devel libdeflate-devel libpsl-devel \
        kernel-headers libcap \
    && dnf clean all
COPY --from=transmission-src /src /src
WORKDIR /src
RUN cmake -S . -B build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr \
        -DENABLE_DAEMON=ON \
        -DENABLE_GTK=OFF \
        -DENABLE_QT=OFF \
        -DENABLE_MAC=OFF \
        -DENABLE_CLI=OFF \
        -DENABLE_UTILS=OFF \
        -DENABLE_TESTS=OFF \
        -DENABLE_NLS=OFF \
        -DINSTALL_LIB=OFF \
        -DINSTALL_DOC=ON \
        -DREBUILD_WEB=OFF \
        -DINSTALL_WEB=ON \
        -DENABLE_UTP=ON \
        -DWITH_CRYPTO=openssl \
        -DWITH_SYSTEMD=OFF \
        -DUSE_SYSTEM_EVENT2=ON \
        -DUSE_SYSTEM_DEFLATE=ON \
        -DUSE_SYSTEM_PSL=ON \
        -DUSE_SYSTEM_MINIUPNPC=OFF \
        -DUSE_SYSTEM_NATPMP=OFF \
        -DUSE_SYSTEM_DHT=OFF \
        -DUSE_SYSTEM_UTP=OFF \
        -DUSE_SYSTEM_B64=OFF \
    && cmake --build build \
    && cmake --install build \
    && test -x /usr/bin/transmission-daemon \
    && test -d /usr/share/transmission/public_html \
    && test ! -e /usr/bin/transmission-remote \
    && if getcap /usr/bin/transmission-daemon | grep -q .; then exit 1; fi

FROM fedora:${FEDORA_VERSION} AS flood
ARG FLOOD_URL FLOOD_SHA256 FLOOD_LICENSE_URL FLOOD_LICENSE_SHA256 FLOOD_REVISION
RUN dnf -y --setopt=install_weak_deps=False install ca-certificates curl tar \
    && curl -fsSL -o /tmp/flood.tar.gz "${FLOOD_URL}" \
    && echo "${FLOOD_SHA256}  /tmp/flood.tar.gz" | sha256sum -c \
    && mkdir -p /opt/transmission-ui \
    && tar -xzf /tmp/flood.tar.gz -C /opt/transmission-ui \
    && test -f /opt/transmission-ui/flood-for-transmission/index.html \
    && mkdir -p /usr/share/licenses/flood-for-transmission \
    && curl -fsSL -o /usr/share/licenses/flood-for-transmission/LICENSE "${FLOOD_LICENSE_URL}" \
    && echo "${FLOOD_LICENSE_SHA256}  /usr/share/licenses/flood-for-transmission/LICENSE" | sha256sum -c \
    && printf '%s\n' \
        "https://github.com/johman10/flood-for-transmission/releases/tag/v1.0.1" \
        "${FLOOD_URL}" \
        "${FLOOD_REVISION}" \
        > /usr/share/licenses/flood-for-transmission/SOURCE \
    && rm /tmp/flood.tar.gz \
    && dnf clean all

FROM fedora:${FEDORA_VERSION} AS transmissionic
ARG TRANSMISSIONIC_VERSION TRANSMISSIONIC_URL TRANSMISSIONIC_SHA256 TRANSMISSIONIC_REVISION
RUN dnf -y --setopt=install_weak_deps=False install ca-certificates curl unzip \
    && curl -fsSL -o /tmp/transmissionic.zip "${TRANSMISSIONIC_URL}" \
    && echo "${TRANSMISSIONIC_SHA256}  /tmp/transmissionic.zip" | sha256sum -c \
    && mkdir -p /tmp/unpack \
    && unzip -q /tmp/transmissionic.zip -d /tmp/unpack \
    && test -f /tmp/unpack/web/index.html \
    && test -f /tmp/unpack/web/LICENSE \
    && test -f /tmp/unpack/web/NOTICE \
    && test -f /tmp/unpack/web/default.json \
    && grep -q "Copyright (c) 2021 Transmissionic" /tmp/unpack/web/LICENSE \
    && grep -q "Copyright (c) 2026 lostinfuture" /tmp/unpack/web/NOTICE \
    && grep -q "script-src 'self'" /tmp/unpack/web/index.html \
    && grep -q 'src="./assets/' /tmp/unpack/web/index.html \
    && mkdir -p /opt/transmission-ui /usr/share/licenses/transmissionic \
    && mv /tmp/unpack/web /opt/transmission-ui/transmissionic \
    && cp /opt/transmission-ui/transmissionic/LICENSE /usr/share/licenses/transmissionic/LICENSE \
    && cp /opt/transmission-ui/transmissionic/NOTICE /usr/share/licenses/transmissionic/NOTICE \
    && printf '%s\n' \
        "https://github.com/lostinfuture/transmissionic/releases/tag/v${TRANSMISSIONIC_VERSION}" \
        "${TRANSMISSIONIC_URL}" \
        "${TRANSMISSIONIC_REVISION}" \
        > /usr/share/licenses/transmissionic/SOURCE \
    && rm -rf /tmp/transmissionic.zip /tmp/unpack \
    && if find /opt/transmission-ui/transmissionic \( -name '*.sh' -o -name '*.py' \) | grep -q .; then echo "script left in transmissionic" >&2; exit 1; fi \
    && dnf clean all

FROM fedora:${FEDORA_VERSION} AS runtime-base
COPY scripts/systemctl-shim /opt/ws-build/systemctl-shim
COPY scripts/cli-wrapper /opt/ws-build/cli-wrapper
RUN set -eu \
    && test "$(readlink -f /var/run)" = /run \
    && install -m 0755 /opt/ws-build/systemctl-shim /usr/bin/systemctl \
    && test "$(head -n 1 /usr/bin/systemctl)" = "# ws-supervisor systemctl shim" \
    && dnf -y --setopt=install_weak_deps=False upgrade \
    && pkgs="bash nftables glibc libstdc++ glib2 zlib libbrotli dbus-libs systemd-libs sudo shadow-utils procps-ng polkit iproute iputils iw ethtool psmisc coreutils libacl gnupg2 ca-certificates curl dbus-daemon openssl-libs libcurl libevent libdeflate libpsl libcap util-linux" \
    && if ! dnf -y --setopt=install_weak_deps=False install $pkgs; then \
         dnf -y --setopt=install_weak_deps=False install --allowerasing $pkgs; \
       fi \
    && command -v setpriv >/dev/null \
    && install -m 0755 /opt/ws-build/systemctl-shim /usr/bin/systemctl \
    && dnf clean all \
    && rm -rf /var/cache/dnf
COPY --from=windscribe-rpm /out /opt/ws-build/windscribe
RUN set -eu \
    && . /opt/ws-build/windscribe/meta.env \
    && test -n "${WINDSCRIBE_TAG}" \
    && test -n "${WINDSCRIBE_VERSION}" \
    && dnf -y --setopt=install_weak_deps=False install /opt/ws-build/windscribe/windscribe-cli.rpm \
    && install -m 0755 /opt/ws-build/systemctl-shim /usr/bin/systemctl \
    && test "$(head -n 1 /usr/bin/systemctl)" = "# ws-supervisor systemctl shim" \
    && test "$(rpm -q --qf '%{VERSION}\n' windscribe-cli)" = "${WINDSCRIBE_VERSION}" \
    && printf '%s\n' "${WINDSCRIBE_VERSION}" > /etc/windscribe-cli.version \
    && printf '%s\n' "${WINDSCRIBE_TAG}" > /etc/windscribe-cli.tag \
    && rpm -q --qf '%{LICENSE}\n' windscribe-cli > /etc/windscribe-cli.license \
    && test -s /etc/windscribe-cli.license \
    && test -x /opt/windscribe/helper \
    && test -x /opt/windscribe/Windscribe \
    && test -x /opt/windscribe/windscribe-cli \
    && test -g /opt/windscribe/Windscribe \
    && rm -f /usr/bin/windscribe-cli \
    && install -m 0755 /opt/ws-build/cli-wrapper /usr/bin/windscribe-cli \
    && getent group windscribe >/dev/null \
    && groupadd --gid 61000 wsvpn \
    && useradd --uid 61000 --gid 61000 --groups windscribe --home-dir /windscribe --shell /usr/sbin/nologin --no-create-home wsvpn \
    && install -d -m 0700 -o 61000 -g 61000 /windscribe \
    && if pgrep -x helper >/dev/null || pgrep -x Windscribe >/dev/null; then \
         killall -q helper || true; \
         killall -q Windscribe || true; \
         echo "helper or engine was running after install" >&2; \
         exit 1; \
       fi \
    && mkdir -p /usr/share/licenses/windscribe-cli \
    && rpm -ql windscribe-cli > /tmp/ws-files \
    && grep -E '(^|/)(LICENSE|COPYING)([^/]*)$' /tmp/ws-files | while read -r f; do \
         if [ -f "$f" ]; then cp -a "$f" /usr/share/licenses/windscribe-cli/; fi; \
       done \
    && if [ -z "$(ls -A /usr/share/licenses/windscribe-cli)" ]; then \
         cp -a /opt/ws-build/windscribe/LICENSE /usr/share/licenses/windscribe-cli/LICENSE; \
         head -n 30 /usr/share/licenses/windscribe-cli/LICENSE | grep -q "GNU GENERAL PUBLIC LICENSE"; \
         head -n 30 /usr/share/licenses/windscribe-cli/LICENSE | grep -q "Version 2"; \
       fi \
    && cp -a /opt/windscribe/open_source_licenses.txt /usr/share/licenses/windscribe-cli/open_source_licenses.txt \
    && test -s /usr/share/licenses/windscribe-cli/open_source_licenses.txt \
    && grep -q "Qt framework (LGPLv3)" /usr/share/licenses/windscribe-cli/open_source_licenses.txt \
    && printf '%s\n' \
        "The windscribe-cli binaries in this image are the unmodified files from the Fedora RPMs published at" \
        "https://github.com/Windscribe/Desktop-App/releases/tag/${WINDSCRIBE_TAG}" \
        "amd64: ${WINDSCRIBE_AMD64_URL}" \
        "arm64: ${WINDSCRIBE_ARM64_URL}" \
        "Those URLs are the binaries that were installed." \
        "The corresponding source for those binaries, under GPL-2 section 3, is the Desktop-App tree at tag ${WINDSCRIBE_TAG}:" \
        "https://github.com/Windscribe/Desktop-App/tree/${WINDSCRIBE_TAG}" \
        "Third-party notices from the RPM, including Qt (LGPLv3), are open_source_licenses.txt in this directory." \
        "That file is copied from /opt/windscribe/open_source_licenses.txt." \
        "Qt is inside the Windscribe and windscribe-cli binaries and is not a separate libQt." \
        > /usr/share/licenses/windscribe-cli/SOURCE \
    && for p in openresolv resolvconf systemd-resolved NetworkManager firewalld wireguard-tools openvpn wireguard-go; do \
         if rpm -q "$p" >/dev/null 2>&1; then echo "$p is installed" >&2; exit 1; fi; \
       done \
    && if command -v wg-quick >/dev/null 2>&1; then echo "wg-quick is installed" >&2; exit 1; fi \
    && test -f /usr/share/dbus-1/session.conf \
    && test ! -e /usr/bin/natpmpc \
    && dnf clean all \
    && rm -rf /var/cache/dnf /tmp/ws-files /opt/ws-build

FROM runtime-base
ARG SUPERVISOR_VERSION
ARG TRANSMISSION_VERSION
ARG TRANSMISSIONIC_VERSION
ARG WINDSCRIBE_LICENSE
COPY --from=supervisor /out/ws-supervisor /usr/bin/ws-supervisor
COPY --from=transmission-build /usr/bin/transmission-daemon /usr/bin/transmission-daemon
COPY --from=transmission-build /usr/share/transmission/public_html /usr/share/transmission/public_html
COPY --from=transmission-src /src/COPYING /usr/share/licenses/transmission/COPYING
COPY --from=flood /opt/transmission-ui/flood-for-transmission /opt/transmission-ui/flood-for-transmission
COPY --from=flood /usr/share/licenses/flood-for-transmission /usr/share/licenses/flood-for-transmission
COPY --from=transmissionic /opt/transmission-ui/transmissionic /opt/transmission-ui/transmissionic
COPY --from=transmissionic /usr/share/licenses/transmissionic /usr/share/licenses/transmissionic
COPY scripts/update-network-manager /tmp/ws-update-network-manager
RUN set -eu \
    && test -n "${WINDSCRIBE_LICENSE}" \
    && test "$(cat /etc/windscribe-cli.license)" = "$(printf '%s\n' "${WINDSCRIBE_LICENSE}")" \
    && test -f /opt/transmission-ui/flood-for-transmission/index.html \
    && test -s /usr/share/licenses/flood-for-transmission/LICENSE \
    && grep -q 6d6c6fda7a507c864085d3c159ca6fe2886de06d /usr/share/licenses/flood-for-transmission/SOURCE \
    && test -f /opt/transmission-ui/transmissionic/index.html \
    && ln -sf /run/ws-supervisor/egress.json /opt/transmission-ui/transmissionic/egress.json \
    && test -s /usr/share/licenses/transmissionic/LICENSE \
    && grep -q "Copyright (c) 2021 Transmissionic" /usr/share/licenses/transmissionic/LICENSE \
    && grep -q b54946e32c83ae89a20558591d61dc5bf388b167 /usr/share/licenses/transmissionic/SOURCE \
    && test ! -e /usr/bin/transmission-remote \
    && test ! -e /usr/bin/natpmpc \
    && ldd /usr/bin/transmission-daemon | tee /tmp/ldd.out \
    && ! grep -E -q 'not found|Error relocating|Error loading' /tmp/ldd.out \
    && rm /tmp/ldd.out \
    && if getcap /usr/bin/transmission-daemon | grep -q .; then exit 1; fi \
    && chmod 0755 /usr/bin/ws-supervisor /usr/bin/transmission-daemon \
    && install -m 0755 /tmp/ws-update-network-manager /opt/windscribe/scripts/update-network-manager \
    && rm -f /tmp/ws-update-network-manager \
    && test "$(sed -n '2p' /opt/windscribe/scripts/update-network-manager)" = "# ws-supervisor resolv.conf writer" \
    && ws_tag="$(cat /etc/windscribe-cli.tag)" \
    && test -n "${ws_tag}" \
    && printf '%s\n' \
        "This image replaces /opt/windscribe/scripts/update-network-manager." \
        "The original script is https://github.com/Windscribe/Desktop-App/blob/${ws_tag}/src/installer/windscribe/linux/opt/windscribe/scripts/update-network-manager" \
        "The replacement is scripts/update-network-manager in https://github.com/lostinfuture/transmission-windscribe" \
        "The windscribe-cli binaries named above stay unmodified." \
        >> /usr/share/licenses/windscribe-cli/SOURCE \
    && grep -q "https://github.com/Windscribe/Desktop-App/tree/${ws_tag}" /usr/share/licenses/windscribe-cli/SOURCE \
    && grep -q "src/installer/windscribe/linux/opt/windscribe/scripts/update-network-manager" /usr/share/licenses/windscribe-cli/SOURCE \
    && grep -q "scripts/update-network-manager in https://github.com/lostinfuture/transmission-windscribe" /usr/share/licenses/windscribe-cli/SOURCE \
    && ! grep -q "Those release assets are the corresponding source" /usr/share/licenses/windscribe-cli/SOURCE \
    && dnf -y copr enable domcyrus/rustnet \
    && dnf -y --setopt=install_weak_deps=False install rustnet \
    && test -x /usr/bin/rustnet \
    && test "$(rpm -q --qf '%{LICENSE}\n' rustnet)" = "Apache-2.0" \
    && rpm -ql rustnet | grep -q LICENSE \
    && ldd /usr/bin/rustnet | tee /tmp/ldd-rustnet.out \
    && ! grep -E -q 'not found|Error relocating|Error loading' /tmp/ldd-rustnet.out \
    && rm /tmp/ldd-rustnet.out \
    && setcap -r /usr/bin/rustnet \
    && if getcap /usr/bin/rustnet | grep -q .; then exit 1; fi \
    && dnf clean all \
    && rm -rf /var/cache/dnf \
    && /usr/bin/ws-supervisor version
LABEL org.opencontainers.image.title=transmission-windscribe \
      org.opencontainers.image.description="Transmission behind the official Windscribe CLI. This is not an official Windscribe image." \
      org.opencontainers.image.version="${SUPERVISOR_VERSION}" \
      org.opencontainers.image.source=https://github.com/lostinfuture/transmission-windscribe \
      org.opencontainers.image.licenses="Apache-2.0 AND (GPL-2.0-only OR GPL-3.0-only) AND GPL-3.0-only AND MIT AND ${WINDSCRIBE_LICENSE}" \
      com.windscribe.cli.license.file=/etc/windscribe-cli.license \
      dev.lostinfuture.transmission.version="${TRANSMISSION_VERSION}" \
      dev.lostinfuture.windscribe-cli.version.file=/etc/windscribe-cli.version \
      dev.lostinfuture.flood.revision=6d6c6fda7a507c864085d3c159ca6fe2886de06d \
      dev.lostinfuture.transmissionic.version="${TRANSMISSIONIC_VERSION}"
EXPOSE 9090 9091
VOLUME ["/data", "/config", "/windscribe"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=180s --retries=3 \
    CMD ["/usr/bin/ws-supervisor", "healthcheck"]
# The Windscribe engine is a Qt program. Locale C makes it log a UTF-8 warning.
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8
ENTRYPOINT ["/usr/bin/ws-supervisor"]
CMD ["run"]
