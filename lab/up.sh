#!/bin/sh
set -eu
here="$(dirname "$0")"
"$here/compose.sh" up -d --build --wait

# The client repo pins the directory's server certificate (public, git-ignored).
mkdir -p "$here/repos/directory-client/trust"
"$here/compose.sh" exec -T ldap cat /tmp/ldap/tls/cert.pem \
  > "$here/repos/directory-client/trust/directory.pem"

# Seed the cluster and write the collector's read-only kubeconfig (git-ignored).
mkdir -p "$here/k8s/out"
"$here/compose.sh" --profile seed build k8s-seed
umask 077
"$here/compose.sh" --profile seed run --rm -T k8s-seed > "$here/k8s/out/readonly.kubeconfig"

# Seed the AWS emulator (a fixed random seed keeps resource ids stable).
(cd "$here/.." && VIRTUAL_ENV= uv run python lab/aws/seed.py)

"$here/compose.sh" ps
