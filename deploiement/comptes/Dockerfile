FROM quay.io/keycloak/keycloak:26.8.4
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
COPY theme /opt/keycloak/themes/
COPY royaume.json /opt/keycloak/data/import/
