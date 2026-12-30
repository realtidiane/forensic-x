FROM python:3.13-slim AS construction
RUN apt-get update && apt-get install -y --no-install-recommends curl g++ libewf-dev make zlib1g-dev
WORKDIR /sleuthkit
RUN curl -fsSL --retry 3 -o /sleuthkit.tar.gz \
      https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.15.0/sleuthkit-4.15.0.tar.gz \
    && echo "3a8c1e7d18a9b81f3e5e8aa78313974aceaafc6e051d636bc92cd7168286eca9  /sleuthkit.tar.gz" | sha256sum -c \
    && tar xzf /sleuthkit.tar.gz --strip-components 1
# Images brutes et E01 seulement : qemu-img réécrit d'abord les disques virtuels en image brute,
# après contrôle, car un disque VMDK peut désigner d'autres fichiers à ouvrir.
RUN ./configure --disable-java --disable-shared --without-afflib --without-libvhdi --without-libvmdk \
      --without-libvslvm --without-libbfio --prefix /opt/sleuthkit >configuration.txt \
    && grep -E "libewf support: +yes" configuration.txt \
    && make -s -j"$(nproc)" >/dev/null && make -s install >/dev/null
WORKDIR /moteur
COPY pyproject.toml README.md ./
COPY src src
RUN pip install --no-cache-dir --target /opt/moteur .

FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      libarchive-tools libewf2 qemu-utils && rm -rf /var/lib/apt/lists/*
COPY --from=construction /opt/sleuthkit/bin/mmls /opt/sleuthkit/bin/fsstat /opt/sleuthkit/bin/fls /opt/sleuthkit/bin/icat /usr/local/bin/
COPY --from=construction /opt/moteur /opt/moteur
# Un disque FAT garde l'heure locale sans son fuseau : TZ=UTC la rend telle qu'elle est écrite.
ENV PYTHONPATH=/opt/moteur PYTHONDONTWRITEBYTECODE=1 HOME=/tmp TZ=UTC
RUN test -x /usr/bin/bsdtar && test -x /usr/bin/qemu-img && mmls -V && fls -V && fsstat -V && icat -V && prlimit --version
USER 65534:65534
CMD ["python3", "-c", "from moteur_sleuthkit.moteur import principal; principal()"]
