#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd web && npm ci && npm run build)
rm -rf build
mkdir -p build/public
cp api/handler.mjs build/handler.mjs
cp -r web/dist/. build/public/
echo "build ok"
