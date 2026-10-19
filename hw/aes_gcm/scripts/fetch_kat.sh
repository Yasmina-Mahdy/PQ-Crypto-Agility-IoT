#!/usr/bin/env bash
# fetch_kat.sh - download NIST CAVP + Wycheproof AES-GCM vectors and build
# build/vectors_var.txt for the HAL co-simulation (scripts/cosim.sh with VEC=).
# Downloads are data only; each goes into its own directory under build/kat.
set -e
HERE="$(cd "$(dirname "$0")/.." && pwd)"
K="$HERE/build/kat"
mkdir -p "$K/cavp" "$K/wycheproof"
curl -sSf -m 300 -o "$K/cavp/gcmtestvectors.zip" \
  https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
curl -sSf -m 300 -o "$K/wycheproof/aes_gcm_test.json" \
  https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/aes_gcm_test.json
PY=python; command -v python >/dev/null || PY=python3
$PY -I -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" \
  "$K/cavp/gcmtestvectors.zip" "$K/cavp/x"
$PY -I "$HERE/scripts/import_kat.py" "$K/cavp/x" "$K/wycheproof/aes_gcm_test.json" \
  "$HERE/build/vectors_var.txt" --seed "${SEED:-1}" --random "${NRAND:-64}"
