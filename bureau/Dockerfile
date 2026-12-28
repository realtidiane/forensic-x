# Le petit Linux livré avec l'application : le moteur Docker officiel, et rien de FORENSIC-X.
FROM docker:29-dind AS linux
COPY bureau/moteur/wsl.conf bureau/moteur/wsl-distribution.conf /etc/
COPY bureau/moteur/daemon.json /etc/docker/daemon.json
COPY --chmod=755 bureau/moteur/forensicx-moteur /usr/local/bin/forensicx-moteur

FROM alpine:3 AS moteur
COPY --from=linux / /linux
RUN mkdir /moteur && tar -czf /moteur/systeme.tar.gz -C /linux .

# Construit l'installeur Windows sans rien installer sur le PC. Voir README.md.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS construction
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
RUN apt-get update && apt-get install -y --no-install-recommends nsis && rm -rf /var/lib/apt/lists/*
WORKDIR /depot/bureau
COPY bureau/ForensicX.csproj bureau/packages.lock.json ./
RUN dotnet restore --locked-mode ForensicX.csproj
COPY . /depot/
COPY --from=moteur /moteur /moteur
RUN bash paquet/assembler.sh /sortie

FROM scratch
COPY --from=construction /sortie/*.exe /
