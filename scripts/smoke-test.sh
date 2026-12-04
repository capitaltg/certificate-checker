#!/usr/bin/env bash
#
# End-to-end smoke test for Certificate Checker (thea).
#
# Builds everything the same way CI does, runs the unit tests, packages the
# production Docker image, boots it against a throwaway Postgres, and checks the
# API and UI. Everything runs in Docker; you only need docker, curl and jq.
#
#   ./scripts/smoke-test.sh            build, test, boot, check, tear down
#   ./scripts/smoke-test.sh --keep     ...and leave the app running for manual testing
#   ./scripts/smoke-test.sh --scan     ...and run a Trivy scan of the image (needs trivy)
#   ./scripts/smoke-test.sh --no-build skip the build/unit tests; reuse the last image
#
# The API responses are saved to scripts/.smoke-output/ so you can diff them
# between two runs (e.g. before and after a dependency upgrade).

set -euo pipefail

KEEP=false; SCAN=false; BUILD=true
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=true ;;
    --scan) SCAN=true ;;
    --no-build) BUILD=false ;;
    -h|--help) sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${SMOKE_PORT:-18080}"
BASE="http://localhost:$PORT"
IMAGE=thea:smoke
NET=thea-smoke
DB=thea-smoke-db
APP=thea-smoke-app
OUT="$ROOT/scripts/.smoke-output"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/thea-smoke"   # gradle/npm caches, owned by you
USER_FLAGS=(-u "$(id -u):$(id -g)" -e HOME=/tmp)      # never leave root-owned files behind

bold() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
FAILURES=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILURES=$((FAILURES + 1)); }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi; }

for tool in docker curl jq; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done

# Only undo what this run created, so a failed run never removes a stack left
# running by an earlier --keep run.
COPIED_STATIC=false; STARTED_STACK=false
cleanup() {
  if $COPIED_STATIC; then rm -rf "$ROOT/thea-api/src/main/resources/static"; fi
  if $STARTED_STACK && ! $KEEP; then
    docker rm -f "$APP" "$DB" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
mkdir -p "$CACHE/gradle" "$CACHE/npm" "$OUT"

# Node + Chromium image: runs the UI unit tests and the in-browser checks below.
docker build -q $($BUILD && echo --pull) -t thea-ui-test -f "$ROOT/scripts/ui-test.Dockerfile" "$ROOT/scripts" >/dev/null

if $BUILD; then
  bold "UI: install, unit tests, production build (node 22 + Chromium, same as CI)"
  docker run --rm "${USER_FLAGS[@]}" -e npm_config_cache=/npm \
    -v "$ROOT/thea-ui":/app -v "$CACHE/npm":/npm -w /app thea-ui-test sh -c '
      set -e
      npm ci --no-audit --no-fund
      npm run test:ci
      npm run ng build -- --aot --output-hashing all --build-optimizer --vendor-chunk'

  bold "API: unit tests and bootJar with the UI bundled (JDK 21, same as CI)"
  rm -rf "$ROOT/thea-api/src/main/resources/static"
  COPIED_STATIC=true
  cp -r "$ROOT/thea-ui/dist/static" "$ROOT/thea-api/src/main/resources/static"
  docker run --rm "${USER_FLAGS[@]}" -e GRADLE_USER_HOME=/gradle \
    -v "$ROOT/thea-api":/app -v "$CACHE/gradle":/gradle -w /app eclipse-temurin:21-jdk \
    ./gradlew build --no-daemon -q

  bold "Docker image"
  docker build -q -t "$IMAGE" "$ROOT/thea-api" >/dev/null
  echo "  built $IMAGE"
fi

bold "Start throwaway Postgres + app on $BASE"
docker rm -f "$APP" "$DB" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
STARTED_STACK=true
docker network create "$NET" >/dev/null
docker run -d --rm --name "$DB" --network "$NET" \
  -e POSTGRES_DB=thea -e POSTGRES_USER=thea -e POSTGRES_PASSWORD=thea postgres:16-alpine >/dev/null
# Check over TCP: during first-boot init Postgres briefly listens on the socket only.
for i in $(seq 1 60); do
  docker exec "$DB" pg_isready -h 127.0.0.1 -U thea -d thea >/dev/null 2>&1 && break
  if [ "$i" -eq 60 ]; then echo "Postgres did not become ready in 60s" >&2; exit 1; fi
  sleep 1
done
docker run -d --name "$APP" --network "$NET" -p "$PORT:8080" \
  -e SPRING_DATASOURCE_DRIVER_CLASS_NAME=org.postgresql.Driver \
  -e SPRING_DATASOURCE_URL=jdbc:postgresql://$DB:5432/thea \
  -e SPRING_DATASOURCE_USERNAME=thea -e SPRING_DATASOURCE_PASSWORD=thea \
  "$IMAGE" >/dev/null

printf '  waiting for app'
for i in $(seq 1 90); do
  if [ "$(curl -s -m 5 "$BASE/actuator/health" | jq -r .status 2>/dev/null)" = UP ]; then break; fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$APP" 2>/dev/null)" != true ]; then
    echo; echo "App container exited. Logs:"; docker logs "$APP" 2>&1 | tail -50; exit 1
  fi
  if [ "$i" -eq 90 ]; then
    echo; echo "App did not report healthy within 3 minutes. Logs:"; docker logs "$APP" 2>&1 | tail -50; exit 1
  fi
  printf '.'; sleep 2
done
echo

bold "Checks"
get() { curl -sf -m 60 "$BASE$1"; }
save() { local name="$1"; shift; "$@" > "$OUT/$name" 2>/dev/null || true; cat "$OUT/$name"; }

check "health endpoint reports UP" \
  test "$(get /actuator/health | jq -r .status)" = UP
check "UI is served at /" \
  grep -q '<app-root' <(get /)
check "UI deep link (/trusted) falls back to index.html" \
  grep -q '<app-root' <(curl -s -m 60 "$BASE/trusted")
check "GET /api/config returns JSON" \
  jq -e 'type == "object"' <(save config.json get /api/config)
check "GET /api/certificates/trusted lists trust anchors" \
  jq -e 'length > 50 and (.[0].sha256 | length) == 64' <(save trusted.json get /api/certificates/trusted)

HOST=example.com
CHAIN=$(save check-good.json curl -sf -m 60 -X POST "$BASE/api/chains?hostname=$HOST")
check "POST /api/chains checks $HOST successfully" \
  jq -e '.success == true and (.certificates | length) >= 2' <<<"$CHAIN"
CHAIN_ID=$(jq -r '.certificateChainId // empty' <<<"$CHAIN")
LEAF=$(jq -r '.certificates[0].sha256 // empty' <<<"$CHAIN")
check "chain timestamp and cert dates are ISO strings" \
  jq -e '(.timestamp | type) == "string" and (.certificates[0].notAfter | type) == "string"' <<<"$CHAIN"

# The Chrome P-256 CA notice must agree with the CA keys in the chain, whatever CA the host uses
# today. (The served chain usually leaves out the root, which the API looks up, so a notice with
# no P-256 CA in the response is possible; for a well-formed chain, a P-256 CA without one is not.)
P256_RULE='(.notices | type) == "array" and .caKeysChecked == true
  and (any(.certificates[1:][]; .certificateAuthority and .keyCurve == "P-256")
       <= any(.notices[]; .code == "CHROME_P256_CA_DISTRUST"))'
check "$HOST gets the Chrome P-256 CA notice when a CA in its chain has a P-256 key" \
  jq -e "$P256_RULE" <<<"$CHAIN"
check "POST /api/chains flags an expired certificate (expired.badssl.com)" \
  jq -e '.success == false and any(.warnings[]; test("expired"; "i"))' \
  <(save check-expired.json curl -sf -m 60 -X POST "$BASE/api/chains?hostname=expired.badssl.com")

check "GET /api/chains/{id} returns the saved chain" \
  jq -e --arg h "$HOST" '.hostname == $h' <(save chain.json get "/api/chains/$CHAIN_ID")

# Post-quantum key exchange probe (needs the internet, like the checks above).
PQ_SANE='.postQuantum | (.status | IN("READY","PARTIAL","NOT_READY","UNKNOWN"))
  and (.supportedGroups | type) == "array"
  and (.tls13Supported == null or (.tls13Supported | type) == "boolean")'
check "POST /api/chains includes a well-formed postQuantum result" \
  jq -e "$PQ_SANE" <<<"$CHAIN"
check "postQuantum result is stored with the chain" \
  jq -e --argjson pq "$(jq -c .postQuantum <<<"$CHAIN")" '.postQuantum == $pq' "$OUT/chain.json"
for PQ_HOST in cloudflare.com google.com; do
  check "$PQ_HOST is post-quantum READY with X25519MLKEM768" \
    jq -e '.postQuantum.status == "READY" and .postQuantum.tls13Supported == true
      and (.postQuantum.supportedGroups | index("X25519MLKEM768"))' \
    <(save "pq-$PQ_HOST.json" curl -sf -m 60 -X POST "$BASE/api/chains?hostname=$PQ_HOST&hideResult=true")
done
check "TLS 1.2-only host (tls-v1-2.badssl.com:1012) is NOT_READY" \
  jq -e '.postQuantum.status == "NOT_READY" and .postQuantum.tls13Supported == false' \
  <(save pq-tls12.json curl -sf -m 60 -X POST "$BASE/api/chains?hostname=tls-v1-2.badssl.com:1012&hideResult=true")
check "GET /api/chains/recent includes $HOST" \
  jq -e --arg h "$HOST" 'any(.[]; .hostname == $h)' <(save recent.json get /api/chains/recent)
check "GET /api/chains/historical/$HOST has history" \
  jq -e 'length >= 1' <(save historical.json get "/api/chains/historical/$HOST")
check "GET /api/chains/includes/{sha256} finds the chain" \
  jq -e 'length >= 1' <(save includes.json get "/api/chains/includes/$LEAF")
check "GET /api/certificates/{sha256} returns the leaf" \
  jq -e --arg s "$LEAF" '.sha256 == $s' <(save certificate.json get "/api/certificates/$LEAF")
check "GET /api/certificates/{sha256}/raw downloads PEM" \
  grep -q 'BEGIN CERTIFICATE' <(get "/api/certificates/$LEAF/raw")
check "GET /api/certificates/{sha256}/chain downloads full chain" \
  test "$(get "/api/certificates/$LEAF/chain" | grep -c 'BEGIN CERTIFICATE')" -ge 2
check "GET /api/certificates/{sha256}/similar returns a list" \
  jq -e 'type == "array"' <(save similar.json get "/api/certificates/$LEAF/similar")
check "GET /api/certificates?filters=subjectDn:$HOST finds it" \
  jq -e 'length >= 1' <(save search.json get "/api/certificates?filters=subjectDn:$HOST")

# Render pages in headless Chromium so we know Angular actually boots and talks to the API.
render() {
  docker run --rm --network "$NET" thea-ui-test chromium --headless --no-sandbox --disable-gpu \
    --disable-dev-shm-usage --virtual-time-budget=15000 --dump-dom "http://$APP:8080$1" 2>/dev/null
}
# The intermediate's fingerprint only appears if its own certificate card rendered.
ISSUER=$(jq -r '.certificates[1].commonName // empty' <<<"$CHAIN")
ISSUER_SHA=$(jq -r '.certificates[1].sha256 // empty' <<<"$CHAIN")
check "browser renders the home page" \
  grep -q 'Inspect TLS Endpoint' <(render /home)
CHAIN_PAGE=$(render "/chain/$CHAIN_ID")
check "browser renders the $HOST chain page with its issuer ($ISSUER)" \
  grep -qiF "${ISSUER_SHA:-<no issuer in API response>}" <<<"$CHAIN_PAGE"
check "browser renders the quantum readiness card" \
  grep -q 'data-test="pq-row"' <<<"$CHAIN_PAGE"
if jq -e 'any(.notices[]?; .code == "CHROME_P256_CA_DISTRUST")' <<<"$CHAIN" >/dev/null; then
  check "browser shows the Chrome P-256 CA notice in the card" \
    grep -q 'Action needed' <<<"$CHAIN_PAGE"
fi

if $SCAN; then
  bold "Trivy scan (HIGH/CRITICAL with a fix available)"
  if command -v trivy >/dev/null; then
    docker save "$IMAGE" -o "$CACHE/image.tar"
    if trivy image --quiet --input "$CACHE/image.tar" --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --scanners vuln; then
      pass "no fixable HIGH/CRITICAL vulnerabilities"
    else
      fail "Trivy found fixable HIGH/CRITICAL vulnerabilities"
    fi
    rm -f "$CACHE/image.tar"
  else
    fail "trivy not installed"
  fi
fi

bold "Result"
echo "  API responses saved in $OUT"
if [ "$FAILURES" -gt 0 ]; then
  echo "  $FAILURES check(s) failed. App logs (tail):"
  docker logs "$APP" 2>&1 | tail -30 | sed 's/^/    /'
fi
if $KEEP; then
  echo "  App left running at $BASE  (stop with: docker rm -f $APP $DB; docker network rm $NET)"
fi
[ "$FAILURES" -eq 0 ] && echo "  All checks passed." || exit 1
