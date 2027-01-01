#!/usr/bin/env bash
# Runs the whole launch stack on https://localhost:8443 with a throwaway signing key and no accounts.
#
#   bash deploy/production-launch/start-local.sh         start
#   bash deploy/production-launch/start-local.sh stop    stop and delete everything it made
#
# The stack refuses a signing key that does not match the source, so it runs from a copy in .local/
# that has the throwaway public key embedded. Emails land in the outbox of the fulfillment volume.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
local_dir="$here/.local"
stack() {
  docker compose -p pv-launch-local --env-file "$local_dir/env" \
    -f "$local_dir/repo/deploy/production-launch/compose.yaml" "$@"
}

if [ -f "$local_dir/env" ]; then stack down --volumes --remove-orphans; fi
rm -rf "$local_dir"
[ "${1:-start}" = stop ] && exit 0

mkdir -p "$local_dir/repo"
git -C "$repo" ls-files -co --exclude-standard -z | tar -C "$repo" --null -T - -c | tar -C "$local_dir/repo" -x
node "$repo/scripts/sign-license.ts" keygen \
  --out-private "$local_dir/license-private.pem" --out-public "$local_dir/license-public.pem"
# The container reads the key as UID 1000, which may not be the user who runs this script.
chmod 644 "$local_dir/license-private.pem"
node -e '
  const fs = require("node:fs");
  const [file, key] = process.argv.slice(1);
  const source = fs.readFileSync(file, "utf8");
  const swapped = source.replace(/-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/, fs.readFileSync(key, "utf8").trim());
  if (swapped === source) throw new Error("The embedded public key was not found.");
  fs.writeFileSync(file, swapped);
' "$local_dir/repo/src/server/license.ts" "$local_dir/license-public.pem"

cat > "$local_dir/env" <<ENV
DOMAIN='localhost'
ACME_EMAIL='ops@example.com'
HTTP_PORT='8081'
HTTPS_PORT='8443'
ENTERPRISE_CONTACT_URL='mailto:sales@example.com'
SUPPORT_URL='mailto:support@example.com'
LICENSE_PRIVATE_KEY_FILE='$local_dir/license-private.pem'
FULFILLMENT_PLAN_MAP_JSON='{"polar":{"local-monthly":{"tier":"team","features":["compliance_export","drift_alerts"],"durationDays":31,"graceDays":14}}}'
POLAR_WEBHOOK_SECRET='$(openssl rand -hex 24)'
EMAIL_PROVIDER='file'
EMAIL_FROM='Platform Visualizer <licenses@example.com>'
ENV
stack up -d --build --wait --wait-timeout 90
echo "Open https://localhost:8443, https://demo.localhost:8443, and https://api.localhost:8443/healthz"
