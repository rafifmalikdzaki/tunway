FROM alpine:3.21

RUN apk add --no-cache openfortivpn ppp microsocks ca-certificates

COPY <<'EOF' /usr/local/bin/entrypoint.sh
#!/bin/sh
set -eu
microsocks -i 0.0.0.0 -p 1080 &
exec openfortivpn "$@"
EOF

RUN chmod 0755 /usr/local/bin/entrypoint.sh

EXPOSE 1080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
