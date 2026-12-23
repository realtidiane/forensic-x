FROM python:3.13-slim AS construction
RUN apt-get update && apt-get install -y --no-install-recommends curl g++ \
    && pip install --no-cache-dir "uv>=0.9"
COPY installer_regles.sh /
RUN /installer_regles.sh /opt/regles
WORKDIR /moteur
ENV UV_PROJECT_ENVIRONMENT=/opt/moteur UV_LINK_MODE=copy UV_PYTHON=/usr/local/bin/python3
COPY pyproject.toml uv.lock README.md ./
COPY src src
RUN uv sync --locked --no-dev --no-editable
# Compilées d'avance : une règle illisible arrête la construction, pas une analyse.
RUN /opt/moteur/bin/python -m moteur_programme.regles /opt/regles/regles.yar /opt/regles/regles.yarc \
    && rm /opt/regles/regles.yar

FROM python:3.13-slim
COPY --from=construction /opt/moteur /opt/moteur
COPY --from=construction /opt/regles /opt/regles
# vivisect, dont capa et FLOSS se servent, veut un nom de compte : le numéro donné par compose n'en a pas.
ENV PATH=/opt/moteur/bin:/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1 HOME=/tmp USER=moteur
RUN capa --version && floss --version && timeout --version
USER 65534:65534
CMD ["moteur-programme"]
