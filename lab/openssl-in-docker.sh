#!/bin/sh
# OpenSSL 3.5 from the lab's TLS image, on the host network. Use it as
# PQC_OPENSSL on a Linux host whose own OpenSSL is older than 3.5 (GitHub's
# Ubuntu runners, for one). Needs the lab images built: lab/up.sh.
exec docker run --rm -i --network host --entrypoint openssl pqc-lab-tls-classical "$@"
