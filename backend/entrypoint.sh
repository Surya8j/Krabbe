#!/bin/sh
set -eu
cd /app
trap 'echo "FATAL: backend entrypoint failed at line $LINENO before reaching exec" >&2' EXIT
echo "Running migrations…"
alembic -c /app/alembic.ini upgrade head
echo "Migrations done. Starting server…"
trap - EXIT
exec "$@"
