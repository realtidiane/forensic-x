# Python autonome : la version livrée avec l'image de Suricata n'est pas maîtrisée.
FROM python:3.13-slim AS construction
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates
COPY installer_regles.sh /
RUN /installer_regles.sh /opt/regles
RUN pip install --no-cache-dir "uv>=0.9"
WORKDIR /moteur
ENV UV_PYTHON_INSTALL_DIR=/opt/python UV_PYTHON_PREFERENCE=only-managed UV_PYTHON=3.13 \
    UV_PROJECT_ENVIRONMENT=/opt/moteur UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
COPY src src
RUN uv sync --locked --no-dev --no-editable

# Image de Suricata tenue par un de ses auteurs, fixée par son empreinte.
FROM jasonish/suricata:8.0.9@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf
COPY --from=construction /opt/regles /opt/regles
COPY --from=construction /opt/python /opt/python
COPY --from=construction /opt/moteur /opt/moteur
COPY suricata.yaml /opt/suricata.yaml
RUN chmod -R a+rX /etc/suricata
RUN suricata -V | sed 's/.*version \([0-9.]*\).*/\1/' >/opt/regles/VERSION && grep -q '^8' /opt/regles/VERSION
ENV PATH=/opt/moteur/bin:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER 65534:65534
ENTRYPOINT []
CMD ["moteur-suricata"]
