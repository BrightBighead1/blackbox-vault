#!/bin/sh
set -eu
export VAULT_HOME="${VAULT_HOME:-$(pwd)/data}"
exec python3 app.py
