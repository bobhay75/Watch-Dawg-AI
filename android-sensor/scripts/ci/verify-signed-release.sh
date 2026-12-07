#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 6 || ! $3 =~ ^[[:xdigit:]]{64}$ || ! $4 =~ ^[[:xdigit:]]{64}$ ||
      ! $5 =~ ^[1-9][0-9]*$ || ! $6 =~ ^[A-Za-z0-9._+-]+$ ]]; then
  echo "Usage: BUNDLETOOL_JAR=/path/to/bundletool.jar bash $0 APK AAB APK_CERT_SHA256 AAB_CERT_SHA256 VERSION_CODE VERSION_NAME" >&2
  exit 2
fi
export LC_ALL=C
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
apk_pin=${3,,}
bundle_pin=${4,,}
version_code=$5
version_name=$6
application_id=com.bobsome1.watchdawg.sensor
min_sdk=26
target_sdk=35
java="${JAVA_HOME:+$JAVA_HOME/bin/}java"
bundletool=${BUNDLETOOL_JAR:?Set BUNDLETOOL_JAR to the verified bundletool-all-1.17.1.jar}
bundletool_digest=$(sha256sum -- "$bundletool")
if [[ ${bundletool_digest%% *} != 45881ead13388872d82c4255b195488b7fc33f2cac5a9a977b0afc5e92367592 ]]; then
  echo 'Bundletool digest does not match the pinned release.' >&2
  exit 1
fi

signer_report=$("${APKSIGNER:-apksigner}" verify --min-sdk-version "$min_sdk" --print-certs "$1")
actual_pin=$(awk -F ': ' '/^Signer #[0-9]+ certificate SHA-256 digest: / { print tolower($2) }' <<< "$signer_report")
if [[ "$actual_pin" != "$apk_pin" ]]; then
  echo 'APK signer does not match the approved certificate or there are multiple signers.' >&2
  exit 1
fi
if grep -Eiq '^Signer #[0-9]+ certificate DN:.*CN=Android Debug([,[:space:]]|$)' <<< "$signer_report"; then
  echo 'The Android Debug certificate is reserved for test APKs.' >&2
  exit 1
fi
echo 'APK signature matches the approved certificate'
if ! "${ZIPALIGN:-zipalign}" -c -P 16 4 "$1"; then
  echo 'APK does not meet Android 16 KiB ZIP alignment requirements.' >&2
  exit 1
fi

"$java" "$script_dir/VerifyBundleSigner.java" "$2" "$bundle_pin"
apk_manifest=$("${AAPT:-aapt}" dump badging "$1")
if [[ "$apk_manifest" != "package: name='$application_id' versionCode='$version_code' versionName='$version_name' "* ]]; then
  echo 'APK package or version does not match the expected release.' >&2
  exit 1
fi
if ! grep -Fxq "sdkVersion:'$min_sdk'" <<< "$apk_manifest" ||
   ! grep -Fxq "targetSdkVersion:'$target_sdk'" <<< "$apk_manifest"; then
  echo 'APK Android SDK levels do not match the expected release.' >&2
  exit 1
fi
apk_xml=$("${AAPT:-aapt}" dump xmltree "$1" AndroidManifest.xml)
if grep -Eq 'application-debuggable' <<< "$apk_manifest" ||
   grep -Eq 'android:testOnly.*0xffffffff|NetGuardProbeService|NetGuardOwnerVpnService|DeepSentinelAdminReceiver|FixtureNotificationListener' <<< "$apk_xml"; then
  echo 'APK contains debug or test-only application settings or components.' >&2
  exit 1
fi
"$java" -jar "$bundletool" validate --bundle="$2"
bundle_config=$("$java" -jar "$bundletool" dump config --bundle="$2")
if ! grep -Eq '"alignment":[[:space:]]*"PAGE_ALIGNMENT_16K"' <<< "$bundle_config"; then
  echo 'App Bundle does not request 16 KiB native-library alignment.' >&2
  exit 1
fi
bundle_package=$("$java" -jar "$bundletool" dump manifest --bundle="$2" --xpath=/manifest/@package)
bundle_code=$("$java" -jar "$bundletool" dump manifest --bundle="$2" --xpath=/manifest/@android:versionCode)
bundle_version=$("$java" -jar "$bundletool" dump manifest --bundle="$2" --xpath=/manifest/@android:versionName)
if [[ "$bundle_package" != "$application_id" || "$bundle_code" != "$version_code" ||
      "$bundle_version" != "$version_name" ]]; then
  echo 'App Bundle package or version does not match the expected release.' >&2
  exit 1
fi
bundle_min_sdk=$("$java" -jar "$bundletool" dump manifest --bundle="$2" --xpath=/manifest/uses-sdk/@android:minSdkVersion)
bundle_target_sdk=$("$java" -jar "$bundletool" dump manifest --bundle="$2" --xpath=/manifest/uses-sdk/@android:targetSdkVersion)
if [[ "$bundle_min_sdk" != "$min_sdk" || "$bundle_target_sdk" != "$target_sdk" ]]; then
  echo 'App Bundle Android SDK levels do not match the expected release.' >&2
  exit 1
fi
bundle_xml=$("$java" -jar "$bundletool" dump manifest --bundle="$2")
if grep -Eq 'android:(debuggable|testOnly)="true"|NetGuardProbeService|NetGuardOwnerVpnService|DeepSentinelAdminReceiver|FixtureNotificationListener' <<< "$bundle_xml"; then
  echo 'App Bundle contains debug or test-only application settings or components.' >&2
  exit 1
fi
echo 'APK and App Bundle match the expected Watch-Dawg package, version, and Android SDK levels'
python3 "$script_dir/check-release-vpn-exclusion.py" "$1" "$2"
python3 "$script_dir/check-native-page-alignment.py" "$1" "$2"
