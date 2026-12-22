FROM python:3.13-slim AS construction
WORKDIR /moteur
COPY pyproject.toml README.md ./
COPY src src
RUN pip install --no-cache-dir --target /opt/moteur .

# Image publiée par le projet Zeek, fixée par son empreinte. Elle contient Python 3.13.
FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366
RUN zeek --version | sed 's/.* //' >/usr/local/zeek/VERSION
COPY --from=construction /opt/moteur /opt/moteur
ENV PYTHONPATH=/opt/moteur PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER 65534:65534
CMD ["python3", "-c", "from moteur_zeek.moteur import principal; principal()"]
