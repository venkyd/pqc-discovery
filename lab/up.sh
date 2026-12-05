#!/bin/sh
set -eu
here="$(dirname "$0")"
"$here/compose.sh" up -d --build --wait
"$here/compose.sh" ps
