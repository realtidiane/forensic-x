# Construit le paquet Debian et Ubuntu sans rien installer sur le PC. Voir ../README.md.
FROM node:24-slim AS node

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS construction
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
COPY . /depot/
WORKDIR /depot/bureau
RUN bash linux/assembler.sh /sortie

FROM scratch
COPY --from=construction /sortie/*.deb /
