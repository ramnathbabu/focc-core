# focc-core image. One image, two roles: FOCC_ROLE=bus | desk (default: desk).
# Build context: core/    docker build -t focc-core:0.9.10 core/
FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src
COPY requirements.lock ./
RUN pip install --no-deps -r requirements.lock
COPY pyproject.toml VERSION ./
COPY src ./src
RUN pip install --no-deps .

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/opt/venv/bin:$PATH \
    FOCC_PATHS_DATA_ROOT=/data FOCC_CONFIG=/config/instance.toml FOCC_ROLE=desk
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin focc \
 && mkdir -p /data /config && chown focc:focc /data
COPY --from=builder /opt/venv /opt/venv
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh
USER focc
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8530 8600
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import os,urllib.request as u;p=8530 if os.environ.get('FOCC_ROLE')=='bus' else 8600;u.urlopen('http://127.0.0.1:%d/healthz'%p,timeout=4)"
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve"]
