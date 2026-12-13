FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential libssl-dev openssl openssh-client python3 rsyslog rsyslog-gnutls redis-server \
    && rm -rf /var/lib/apt/lists/*
COPY haproxy.tgz /build/
RUN cd /build && tar -xzf haproxy.tgz \
    && make -C haproxy-3.2.28 -j2 TARGET=linux-glibc USE_OPENSSL=1 \
    && install -m 0755 haproxy-3.2.28/haproxy /usr/local/bin/haproxy && rm -rf /build
COPY --chmod=0755 otelcol-contrib /usr/local/bin/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/src
WORKDIR /app
USER 65534:65534
CMD ["sh", "-ec", "python3 scripts/receiver_lab.py --otel /usr/local/bin/otelcol-contrib --rsyslog /usr/sbin/rsyslogd && python3 scripts/haproxy_lab.py /usr/local/bin/haproxy /usr/bin/redis-server"]
