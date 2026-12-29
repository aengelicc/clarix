# Clarix backend image — supports both the web API (default) and the CLI.
#
# Run modes:
#   docker run --rm -p 8000:8000 clarix                  # web API on :8000
#   docker run --rm clarix scan /src --format sarif      # one-shot CLI scan
#   docker run --rm -v $(pwd):/src clarix scan /src     # scan a local repo
#
# Image layers (in order, cached independently for fast rebuilds):
#   1. System deps (git, tini)
#   2. Python deps from pyproject.toml
#   3. Application source (app/, clarix_cli/, entrypoint.sh)

FROM python:3.12-slim AS deps

# System packages we need: git for any future git-based installs, tini for
# proper signal handling in containers.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git tini \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first so this layer caches independently of source changes.
COPY pyproject.toml constraints.txt ./
COPY app/ ./app/
COPY clarix_cli/ ./clarix_cli/
RUN pip install --no-cache-dir -c constraints.txt -c app/data/scanners/python/requirements.txt ".[reports]"

# ---- external scanners ------------------------------------------------------
# Separate programs with their own licenses. Checkov and njsscan get their own
# environments because their dependencies conflict with each other's.
# Their versions are in app/data/scanners, where Dependabot and the app read them.
# The two images below are named there as well (app/data/scanners/images).
FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612 AS osv-scanner
FROM golang:1.27 AS vegeta
WORKDIR /build
COPY app/data/scanners/vegeta/go.mod app/data/scanners/vegeta/go.sum ./
RUN CGO_ENABLED=0 go install github.com/tsenart/vegeta/v12
FROM node:24-slim AS oxlint
WORKDIR /opt/oxlint
COPY app/data/scanners/oxlint/package.json app/data/scanners/oxlint/package-lock.json ./
RUN npm ci --no-audit --no-fund
FROM python:3.12-slim AS scanners
COPY app/data/scanners/checkov/requirements.txt /build/checkov.txt
COPY app/data/scanners/njsscan/requirements.txt /build/njsscan.txt
RUN python -m venv /opt/checkov && /opt/checkov/bin/pip install --no-cache-dir -r /build/checkov.txt \
 && python -m venv /opt/njsscan && /opt/njsscan/bin/pip install --no-cache-dir -r /build/njsscan.txt

# ---- runtime stage (kept as a single stage here; Clarix image is small) -----
FROM python:3.12-slim

# Same system packages as the builder.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git tini libstdc++6 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -r clarix && useradd -r -m -g clarix clarix

WORKDIR /app

# Copy installed Python packages and the application source.
COPY --from=deps /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=deps /usr/local/bin /usr/local/bin
COPY --from=scanners /opt /opt
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=vegeta /go/bin/vegeta /usr/local/bin/vegeta
COPY --from=oxlint /opt/oxlint /opt/oxlint
COPY --from=oxlint /usr/local/bin/node /usr/local/bin/node
COPY --from=osv-scanner /osv-scanner /usr/local/bin/osv-scanner
RUN ln -s /opt/checkov/bin/checkov /opt/njsscan/bin/njsscan /opt/oxlint/node_modules/.bin/oxlint /usr/local/bin/
COPY --from=deps /app/app/ ./app/
COPY --from=deps /app/clarix_cli/ ./clarix_cli/
COPY entrypoint.sh /usr/local/bin/clarix-docker
RUN chmod +x /usr/local/bin/clarix-docker

# Scans, reports and AI replies. Mount a volume here to keep them.
RUN mkdir /data && chown clarix:clarix /data && chmod 700 /data
ENV CLARIX_IN_DOCKER=1 DATA_DIR=/data OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/data/osv

USER clarix

ENV PORT=8000
EXPOSE 8000

# tini reaps zombies and forwards signals — important for clean shutdown.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/clarix-docker"]
CMD ["serve"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request, sys; \
sys.exit(0 if urllib.request.urlopen('http://localhost:8000/api/health', timeout=2).status == 200 else 1)" \
    || exit 1
