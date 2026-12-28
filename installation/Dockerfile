# L'outil d'installation : le même que celui des applications Windows et Linux (../bureau/paquet), et des questions en plus.
FROM python:3.13-alpine
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
COPY . /paquet/forensic-x/
WORKDIR /paquet
# Le code doit rester lisible par les comptes des services, même extrait sous un compte qui ferme tout.
RUN mv forensic-x/bureau/paquet/outil.py forensic-x/installation/accueil.py . \
    && sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' forensic-x/bureau/ForensicX.csproj > version \
    && rm -r forensic-x/bureau forensic-x/installation && chmod -R u=rwX,go=rX . \
    && find forensic-x -name '*.sh' -exec chmod a+x {} +  # certains outils perdent ce droit en décompressant
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
ENTRYPOINT ["python3", "/paquet/outil.py"]
