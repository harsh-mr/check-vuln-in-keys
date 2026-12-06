# Nginx compiled against OpenSSL 3.5+ (Alpine 3.22+) with native X25519MLKEM768 and HTTP/3 QUIC.
# Verify OpenSSL >= 3.5 at build time so the container fails fast on outdated base images.
FROM nginx:1.28-alpine

RUN nginx -V 2>&1 | grep -iE 'OpenSSL 3\.[5-9]|OpenSSL [4-9]\.' || \
    (echo "ERROR: Base image OpenSSL is < 3.5. Switch to Alpine 3.22+ / OpenSSL 3.5+ image." && exit 1)

RUN mkdir -p /var/www/probe /etc/nginx/certs \
 && printf '{"ok":true,"service":"quantafeed-nettest"}\n' > /var/www/probe/probe.json

COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/conf.d/ /etc/nginx/conf.d/

EXPOSE 80/tcp 443/tcp 443/udp
