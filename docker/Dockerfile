# One image, three entrypoints (api | mcp | worker). Pinned base by tag; pin by digest in your registry pipeline.
FROM python:3.13-slim-bookworm AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/remediation-framework/src
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY remediation-framework ./remediation-framework
COPY enterprise-security-kb ./enterprise-security-kb
RUN useradd -u 10001 -m app && mkdir -p /work && chown app /work
USER 10001
ENV WORKSPACE_ROOT=/work
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:8000/healthz')" || exit 1
CMD ["uvicorn", "remediation.bootstrap:api_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
