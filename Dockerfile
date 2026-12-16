# Morphe VPS Autobuilder — Dockerfile (non-root, JRE 21 + apksigner + Python 3 + supercronic)
FROM eclipse-temurin:21-jre-noble

ARG TARGETARCH
ARG SUPERCRONIC_VERSION=v0.2.33

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        python3 \
        python3-requests \
        unzip \
        apksigner \
        tzdata \
    && rm -rf /var/lib/apt/lists/*

# Install supercronic (cron designed for non-root containers)
RUN case "${TARGETARCH}" in \
      amd64) SUPERCRONIC_ARCH="linux-amd64" ;; \
      arm64) SUPERCRONIC_ARCH="linux-arm64" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}" && exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/aptible/supercronic/releases/download/${SUPERCRONIC_VERSION}/supercronic-${SUPERCRONIC_ARCH}" \
         -o /usr/local/bin/supercronic \
    && chmod +x /usr/local/bin/supercronic

# Create dedicated unprivileged user (UID/GID 1000)
RUN groupadd -g 1000 morphe || true \
    && useradd -m -u 1000 -g 1000 -s /bin/bash morphe || true

WORKDIR /app

COPY scripts/ /app/scripts/
COPY web/ /app/web/
RUN chmod +x /app/scripts/entrypoint.sh /app/scripts/generate_keystore.sh /app/scripts/web_server.py \
    && mkdir -p /data /output /keys /config /tmp/morphe-work \
    && chown -R 1000:1000 /app /data /output /tmp/morphe-work

USER 1000:1000

EXPOSE 8090

ENTRYPOINT ["/app/scripts/entrypoint.sh"]
