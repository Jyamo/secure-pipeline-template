# FIX: base image pinned by digest, so a rebuild can't silently pick up a different image.
# Dependabot keeps this current. Tag shown for humans; the digest is what is actually used.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
# Links the GHCR package to this repository on first push, so the workflow's GITHUB_TOKEN is
# allowed to write to it. Without a link, the first manifest push can be denied.
LABEL org.opencontainers.image.source="https://github.com/Jyamo/secure-pipeline-template"
# Patch layer: the pinned base image was built before some Debian security fixes landed (Trivy
# reported fixed HIGH findings in openssl and libzstd). Upgrading in place closes that window.
# Trade-off: this layer is not byte-reproducible. Delete it when the base image is rebuilt.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY app.py config.py ./
# FIX (was running as root): a fixed, numeric, non-root user. Numeric so Kubernetes
# runAsNonRoot checks can verify it.
RUN useradd --system --uid 10001 --no-create-home app
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "app:app"]
