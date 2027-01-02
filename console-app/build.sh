#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd web && npm ci && npm run build)
rm -rf build
mkdir -p build/public
cp api/handler.mjs api/auth.mjs api/store.mjs api/roles.mjs build/
cp -r web/dist/. build/public/
echo "build ok"
