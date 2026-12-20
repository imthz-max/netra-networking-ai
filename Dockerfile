# Optional non-root loopback container image for NETRA API & prebuilt dashboard.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/netra

WORKDIR /app

RUN groupadd --gid 10001 netra \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin netra

COPY pyproject.toml README.md ./
COPY netra ./netra

RUN pip install --no-cache-dir --no-compile . \
    && mkdir -p /app/.netra \
    && chown -R netra:netra /app /home/netra

USER 10001:10001

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; req = urllib.request.Request('http://127.0.0.1:8765/api/v1/health'); urllib.request.urlopen(req, timeout=3)" || exit 1

ENTRYPOINT ["python", "-m", "netra"]
CMD ["--config", "/app/netra.toml", "serve"]
