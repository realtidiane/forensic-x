# L'outil qui installe la plateforme sur un PC, sans Python ni terminal Linux à y ouvrir.
# Il porte le code de FORENSIC-X et parle au Docker du PC. Il ne tourne que le temps d'une commande.
FROM python:3.13-alpine
COPY --from=docker:29-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29-cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
# ADD ouvre l'archive et garde les droits d'exécution, que Windows ne connaît pas.
ADD plateforme.tar.gz /paquet/
COPY outil.py version /paquet/
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
ENTRYPOINT ["python3", "/paquet/outil.py"]
