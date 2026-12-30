FROM python:3.13-slim AS construction
RUN pip install --no-cache-dir "uv>=0.9"
WORKDIR /moteur
ENV UV_PROJECT_ENVIRONMENT=/opt/moteur UV_LINK_MODE=copy UV_PYTHON=/usr/local/bin/python3
COPY pyproject.toml uv.lock README.md ./
COPY src src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim
# bsdtar ouvre les archives 7-Zip, RAR et CAB, et les images de CD.
RUN apt-get update && apt-get install -y --no-install-recommends libarchive-tools && rm -rf /var/lib/apt/lists/*
COPY --from=construction /opt/moteur /opt/moteur
ENV PATH=/opt/moteur/bin:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 HOME=/tmp TZ=UTC
RUN python3 -c "import pypff, pylnk, pyscca, pyesedb, olefile, pypdf, PIL, xlrd" && test -x /usr/bin/bsdtar
USER 65534:65534
CMD ["moteur-documents"]
