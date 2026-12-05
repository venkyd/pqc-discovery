#!/bin/sh
# Generates a throwaway key and self-signed certificate inside the container,
# then serves TLS with the configured groups. Nothing is written to the host.
set -eu

case "$KEY_ALG" in
  rsa)
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /tmp/key.pem -out /tmp/cert.pem -days 3650 -subj "/CN=$CN"
    ;;
  ecdsa)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout /tmp/key.pem -out /tmp/cert.pem -days 365 -subj "/CN=$CN"
    ;;
  *)
    echo "unknown KEY_ALG: $KEY_ALG" >&2
    exit 1
    ;;
esac

exec openssl s_server -accept 8443 -cert /tmp/cert.pem -key /tmp/key.pem \
  -groups "$TLS_GROUPS" -www
