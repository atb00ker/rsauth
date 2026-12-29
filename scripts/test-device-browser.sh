#!/usr/bin/env bash
# Runs against an isolated database created by sqlx::test. No secrets go to stdout.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
: "${DATABASE_URL:?Set DATABASE_URL to a disposable PostgreSQL instance}"
export RSAUTH_TEST_DEVICE_PORT="${RSAUTH_TEST_DEVICE_PORT:-48542}"
provider_port="${RSAUTH_TEST_DEVICE_PROVIDER_PORT:-48543}"
export RSAUTH_TEST_DEVICE_ISSUER="http://127.0.0.1:$provider_port"
export RSAUTH_TEST_DEVICE_PASSWORD=device-browser-test

fixture=$(mktemp -d)
container="rsauth-device-browser-${fixture##*.}"
started=false
cleanup() {
  if "$started"; then docker stop "$container" >/dev/null; fi
  unlink "$fixture/dex.yaml"
  rmdir "$fixture"
}
trap cleanup EXIT
cat > "$fixture/dex.yaml" <<YAML
issuer: $RSAUTH_TEST_DEVICE_ISSUER
storage:
  type: memory
web:
  http: 127.0.0.1:$provider_port
oauth2:
  skipApprovalScreen: true
staticClients:
  - id: browser-fixture
    name: RSAuth browser fixture
    public: true
    redirectURIs:
      - http://localhost:$RSAUTH_TEST_DEVICE_PORT/device
enablePasswordDB: true
staticPasswords:
  - email: device@example.test
    hash: '\$2b\$10\$abcdefghijklmnopqrstuumRCkz2ehHKa4M810gawlXECyLo8yK0m'
    username: device_provider
    userID: 5cb4825d-a412-4b13-90f2-b182ef61c369
YAML

chmod 644 "$fixture/dex.yaml"
docker run --rm --detach --name "$container" --network host \
  --mount "type=bind,src=$fixture/dex.yaml,dst=/etc/dex/fixture.yaml,readonly" \
  ghcr.io/dexidp/dex:v2.44.0@sha256:5d0656fce7d453c0e3b2706abf40c0d0ce5b371fb0b73b3cf714d05f35fa5f86 \
  dex serve /etc/dex/fixture.yaml >/dev/null
started=true
provider="$RSAUTH_TEST_DEVICE_ISSUER/.well-known/openid-configuration"
for _ in {1..30}; do
  if curl --silent --fail --max-time 1 "$provider" >/dev/null; then break; fi
  sleep 1
done
curl --silent --fail --max-time 1 "$provider" >/dev/null
cargo test -p rsauth --all-features --locked --test facade postgres::device_browser::real_browser_device_approval -- --ignored --exact --quiet
