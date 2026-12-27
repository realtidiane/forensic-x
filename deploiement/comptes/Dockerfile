FROM quay.io/keycloak/keycloak:26.8.4 AS keycloak

FROM eclipse-temurin:21-jdk AS appareil
COPY --from=keycloak /opt/keycloak/lib/lib /keycloak/lib/lib
COPY appareil /appareil
RUN /appareil/construire.sh /keycloak /forensicx-appareil.jar

FROM keycloak
ENV KC_DB=postgres KC_HEALTH_ENABLED=true
COPY --from=appareil /forensicx-appareil.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
COPY theme /opt/keycloak/themes/
COPY royaume.json /opt/keycloak/data/import/
