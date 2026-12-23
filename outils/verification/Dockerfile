# Machine jetable pour verifier.sh : Docker, un navigateur et de quoi monter un disque NTFS.
FROM mcr.microsoft.com/playwright:v1.66.1-noble
RUN apt-get update && apt-get install -y --no-install-recommends \
      docker.io docker-buildx docker-compose-v2 ewf-tools fuse3 g++ iproute2 iptables ntfs-3g \
      pipx sudo unzip uuid-runtime \
    && rm -rf /var/lib/apt/lists/*
RUN PIPX_BIN_DIR=/usr/local/bin PIPX_HOME=/opt/pipx pipx install "uv>=0.9"
RUN echo "ubuntu ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/essai && usermod -aG docker ubuntu
COPY dans_la_machine.sh /
ENTRYPOINT ["/dans_la_machine.sh"]
