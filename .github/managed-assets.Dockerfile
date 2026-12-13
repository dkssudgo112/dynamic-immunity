FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-common && \
    echo 'create_main_cluster = false' >> /etc/postgresql-common/createcluster.conf && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssl postgresql-15 redis-server && rm -rf /var/lib/apt/lists/*
COPY netbox.tgz /tmp/
RUN mkdir /opt/netbox && tar -xzf /tmp/netbox.tgz -C /opt/netbox --strip-components=1 && \
    sed 's/psycopg\[c,pool\]/psycopg[binary,pool]/' /opt/netbox/requirements.txt > /tmp/requirements.txt && \
    python -m pip install --only-binary=:all: --no-cache-dir -r /tmp/requirements.txt ansible-core==2.22.1 && \
    rm /tmp/netbox.tgz /tmp/requirements.txt

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/src
USER 65534:65534
CMD ["python", "scripts/fleet_lab.py", "--pg", "/usr/lib/postgresql/15/bin", "--redis", "/usr/bin/redis-server", "--netbox", "/opt/netbox", "--ansible", "/usr/local/bin/ansible-inventory"]
