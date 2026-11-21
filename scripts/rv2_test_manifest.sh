#!/bin/sh
# Test helper: an issuer key (once per dir) and a signed risk-engine manifest for one peer.
#   scripts/rv2_test_manifest.sh DIR DEVICE_ID DEVICE_CLASS '"type-a", "type-b"' [OUT]
# Writes DIR/issuer.pk / DIR/issuer.sk (if missing) and OUT (default DIR/DEVICE_ID.json, the name the gateway's
# --manifest-dir looks up). DEVICE_ID must be the peer certificate's name: the gateway binds the manifest to it.
# Needs ./rv2_manifest_tool (make rv2_manifest_tool). Test / demo only: the issuer secret key is a plain file.
set -u
dir=$1; id=$2; cls=$3; types=$4; out=${5:-$1/$2.json}
mkdir -p "$dir"
[ -f "$dir/issuer.sk" ] || ./rv2_manifest_tool keygen "$dir/issuer" >/dev/null || { echo "rv2_manifest_tool keygen failed" >&2; exit 1; }
today=$(date -u +%Y-%m-%d); next=$(date -u -d '+1 year' +%Y-%m-%d 2>/dev/null || echo 2099-01-01)
cat > "$dir/.unsigned.json" <<EOF
{ "device_id": "$id", "device_class": "$cls", "certificate_serial": "bound-by-name", "stream_types": [$types],
  "registry_version": "2026-10-29-proposed", "issued_by": "test-issuer", "issued_on": "$today", "expires_on": "$next", "signature": "x" }
EOF
./rv2_manifest_tool sign "$dir/issuer.sk" "$dir/.unsigned.json" > "$out" || { echo "manifest signing failed" >&2; exit 1; }
rm -f "$dir/.unsigned.json"
