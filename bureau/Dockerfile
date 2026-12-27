# Construit l'application Windows sans rien installer sur le PC. Voir README.md.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS construction
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1
WORKDIR /depot/bureau
COPY bureau/ForensicX.csproj bureau/packages.lock.json ./
RUN dotnet restore --locked-mode ForensicX.csproj
COPY bureau/ ./
COPY deploiement/comptes/theme/forensicx/login/resources /depot/deploiement/comptes/theme/forensicx/login/resources
RUN dotnet build --no-restore -c Release -o /sortie ForensicX.csproj && cp installer.ps1 desinstaller.ps1 /sortie/

FROM scratch
COPY --from=construction /sortie /
