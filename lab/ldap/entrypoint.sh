#!/bin/sh
# Generates a throwaway key and self-signed certificate inside the container,
# then serves LDAP with StartTLS on 1389 and LDAPS on 1636.
set -eu
mkdir -p /tmp/ldap/data /tmp/ldap/tls
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/ldap/tls/key.pem \
  -out /tmp/ldap/tls/cert.pem -days 3650 -subj "/CN=directory.lab"
cat > /tmp/ldap/slapd.conf <<EOF
include /etc/openldap/schema/core.schema
pidfile /tmp/ldap/slapd.pid
modulepath /usr/lib/openldap
moduleload back_mdb.so
TLSCertificateFile /tmp/ldap/tls/cert.pem
TLSCertificateKeyFile /tmp/ldap/tls/key.pem
TLSCACertificateFile /tmp/ldap/tls/cert.pem
database mdb
suffix "dc=lab"
rootdn "cn=admin,dc=lab"
rootpw labonly
directory /tmp/ldap/data
EOF
exec slapd -f /tmp/ldap/slapd.conf -h "ldap://0.0.0.0:1389 ldaps://0.0.0.0:1636" -d 0
