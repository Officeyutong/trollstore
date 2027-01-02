#!/bin/sh
# Build Bootstrap/Resources/helper_payload.bin from a built TrollHelper app.
# Usage: Bootstrap/scripts/make_payload.sh <TrollStorePersistenceHelper> <ents_PersistenceHelperApp.plist> <ct261_sign_host> [<ldid>]
set -e
if [ $# -lt 3 ]; then
    echo "usage: $0 <TrollStorePersistenceHelper> <ents_PersistenceHelperApp.plist> <ct261_sign_host> [<ldid>]" >&2
    exit 2
fi
BOOTSTRAP=$(cd "$(dirname "$0")/.." && pwd)
HELPER="$1"
ENTS="$2"
SIGN="$3"
LDID="${4:-/home/non-root-user/theos/toolchain/linux/iphone/bin/ldid}"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cp "$HELPER" "$TMP/helper"
python3 - "$ENTS" "$TMP/ents.plist" <<'PY'
import plistlib, sys
d = plistlib.load(open(sys.argv[1], 'rb'))
d['application-identifier'] = 'com.apple.tips'
plistlib.dump(d, open(sys.argv[2], 'wb'))
PY
"$LDID" -r "$TMP/helper" 2>/dev/null || true
"$LDID" -Hsha256 -S"$TMP/ents.plist" "$TMP/helper"
"$SIGN" "$TMP/helper"
printf 'TS3HELPER0000001' > "$BOOTSTRAP/Resources/helper_payload.bin"
cat "$TMP/helper" >> "$BOOTSTRAP/Resources/helper_payload.bin"
chmod 644 "$BOOTSTRAP/Resources/helper_payload.bin"
echo "wrote $BOOTSTRAP/Resources/helper_payload.bin"
