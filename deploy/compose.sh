#!/bin/sh
# Run docker compose with the sandbox and lockdown files, e.g. ./compose.sh up -d
# Plain "docker compose up" would recreate the containers without them.
cd "$(dirname "$0")/../.." || exit 1
TRACECAT__EXECUTOR_BACKEND=nsjail exec docker compose --project-directory . \
  -f docker-compose.yml \
  -f triage-poc/deploy/docker-compose.sandbox.yml \
  -f triage-poc/deploy/docker-compose.lockdown.yml "$@"
