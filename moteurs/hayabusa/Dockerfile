FROM python:3.13-slim AS construction
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip
COPY installer_hayabusa.sh /
RUN /installer_hayabusa.sh /opt/hayabusa
RUN pip install --no-cache-dir "uv>=0.9"
WORKDIR /moteur
ENV UV_PROJECT_ENVIRONMENT=/opt/moteur UV_LINK_MODE=copy UV_PYTHON=/usr/local/bin/python3
COPY pyproject.toml uv.lock README.md ./
COPY src src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim
COPY --from=construction /opt/hayabusa /opt/hayabusa
COPY --from=construction /opt/moteur /opt/moteur
ENV PATH=/opt/moteur/bin:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER 65534:65534
CMD ["moteur-hayabusa"]
