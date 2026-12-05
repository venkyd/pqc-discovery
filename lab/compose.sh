#!/bin/sh
# Runs Docker Compose for the lab, using the plugin (`docker compose`) when it
# is installed and the standalone `docker-compose` binary otherwise.
set -eu
cd "$(dirname "$0")"
if docker compose version >/dev/null 2>&1; then
  exec docker compose "$@"
elif command -v docker-compose >/dev/null 2>&1; then
  exec docker-compose "$@"
else
  echo "Docker Compose not found: install the compose plugin or docker-compose" >&2
  exit 1
fi
