#!/bin/sh
# Starts your app, scans it, stops it, and exits with Pentry's exit code.
# Works on any CI that can run a shell script and read JUnit XML.
set -u

START=${PENTRY_START:-npm start}
TARGET=${PENTRY_TARGET:-http://localhost:3000}
VERSION=${PENTRY_VERSION:-1}
REPORT=${PENTRY_REPORT:-pentry-junit.xml}
WAIT=${PENTRY_WAIT:-60}

sh -c "$START" &
APP=$!
trap 'pkill -P "$APP" 2>/dev/null; kill "$APP" 2>/dev/null' EXIT

until node -e 'fetch(process.argv[1], { redirect: "manual" }).then(() => process.exit(0), () => process.exit(1))' "$TARGET"; do
  WAIT=$((WAIT - 1))
  if [ "$WAIT" -le 0 ] || ! kill -0 "$APP" 2>/dev/null; then
    echo "The app did not start at $TARGET" >&2
    exit 2
  fi
  sleep 1
done
# Something else may already be listening on that port.
sleep 1
if ! kill -0 "$APP" 2>/dev/null; then
  echo "The app exited, so whatever answers at $TARGET is not the app" >&2
  exit 2
fi

# PENTRY_CHANGED is the git ref a pull request is compared with.
if [ -n "${PENTRY_CHANGED:-}" ]; then
  set -- --changed "$PENTRY_CHANGED" "$@"
fi
${PENTRY_BIN:-npx --yes "@red_official/pentry@$VERSION"} scan "$TARGET" \
  --format junit --output "$REPORT" --summary pentry-summary.md "$@"
