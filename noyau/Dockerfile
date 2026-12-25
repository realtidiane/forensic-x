FROM ubuntu:26.04 AS construction
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/outils && /opt/outils/bin/pip install --no-cache-dir "uv>=0.9"
WORKDIR /noyau
ENV UV_PYTHON=/usr/bin/python3 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/noyau
COPY pyproject.toml uv.lock README.md ./
RUN /opt/outils/bin/uv sync --locked --no-dev --no-install-project
COPY src src
RUN /opt/outils/bin/uv sync --locked --no-dev --no-editable

FROM ubuntu:26.04
# ca-certificates : le passeur vérifie à qui il parle.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=construction /opt/noyau /opt/noyau
ENV PATH=/opt/noyau/bin:/usr/bin:/bin PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 65534:65534
EXPOSE 8000
CMD ["uvicorn", "--factory", "forensicx_noyau.api:application", "--host", "0.0.0.0", "--port", "8000"]
