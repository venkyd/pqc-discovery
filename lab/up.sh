#!/bin/sh
set -eu
here="$(dirname "$0")"
"$here/compose.sh" up -d --build --wait

# The client repo pins the directory's server certificate (public, git-ignored).
mkdir -p "$here/repos/directory-client/trust"
"$here/compose.sh" exec -T ldap cat /tmp/ldap/tls/cert.pem \
  > "$here/repos/directory-client/trust/directory.pem"

"$here/compose.sh" ps
