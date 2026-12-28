FROM python:3.13-slim AS construction
# Sur une puce ARM, dont celles des Mac, « zstd » n'est pas fourni déjà compilé.
RUN [ "$(uname -m)" = x86_64 ] || { apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev; }
RUN pip install --no-cache-dir "uv>=0.9"
WORKDIR /moteur
ENV UV_PROJECT_ENVIRONMENT=/opt/moteur UV_LINK_MODE=copy UV_PYTHON=/usr/local/bin/python3
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim
COPY --from=construction /opt/moteur /opt/moteur
ENV PATH=/opt/moteur/bin:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER 65534:65534
CMD ["moteur-plaso"]
