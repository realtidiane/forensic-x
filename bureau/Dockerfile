# Construit l'installeur Windows sans rien installer sur le PC. Voir README.md.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS construction
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
RUN apt-get update && apt-get install -y --no-install-recommends nsis && rm -rf /var/lib/apt/lists/*
WORKDIR /depot/bureau
COPY bureau/ForensicX.csproj bureau/packages.lock.json ./
RUN dotnet restore --locked-mode ForensicX.csproj
COPY . /depot/
RUN bash paquet/assembler.sh /sortie

FROM scratch
COPY --from=construction /sortie/*.exe /
