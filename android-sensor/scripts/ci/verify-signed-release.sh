#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 || ! $3 =~ ^[[:xdigit:]]{64}$ || ! $4 =~ ^[[:xdigit:]]{64}$ ]]; then
  echo "Usage: APKSIGNER=/path/to/apksigner bash $0 APK AAB APK_CERT_SHA256 AAB_CERT_SHA256" >&2
  exit 2
fi
export LC_ALL=C
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
apk_pin=${3,,}
bundle_pin=${4,,}

signer_report=$("${APKSIGNER:-apksigner}" verify --min-sdk-version 26 --print-certs "$1")
actual_pin=$(awk -F ': ' '/^Signer #[0-9]+ certificate SHA-256 digest: / { print tolower($2) }' <<< "$signer_report")
if [[ "$actual_pin" != "$apk_pin" ]]; then
  echo 'APK signer does not match the approved certificate or there are multiple signers.' >&2
  exit 1
fi
echo 'APK signature matches the approved certificate'

"${JAVA_HOME:+$JAVA_HOME/bin/}java" "$script_dir/VerifyBundleSigner.java" "$2" "$bundle_pin"
python3 "$script_dir/check-release-vpn-exclusion.py" "$1" "$2"
