# syntax=docker/dockerfile:1
# Official Python 3.11 slim Bookworm image.
# Bookworm receives security fixes for the OS packages found by container scans.
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

WORKDIR /srv/vulntracker

# Apply current security updates from the pinned Debian distribution repositories.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --home-dir /nonexistent --shell /usr/sbin/nologin appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /data /srv/vulntracker

COPY requirements-prod.txt ./requirements-prod.txt
RUN python -m pip install --no-cache-dir --upgrade setuptools==84.2.1 wheel==0.48.0 jaraco.context==6.1.2 \
    && python -m pip install --no-cache-dir -r requirements-prod.txt

COPY --chown=appuser:appuser app/ ./app/

USER 10001:10001
WORKDIR /srv/vulntracker/app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
