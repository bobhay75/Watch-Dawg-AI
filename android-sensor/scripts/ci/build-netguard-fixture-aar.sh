#!/usr/bin/env bash
# Build the isolated TCP fixture dependency from a pinned checkout and NDK.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 <HEV checkout> <Android NDK r27d directory> <output AAR>" >&2
  exit 2
fi
checkout=$(realpath "$1")
ndk=$(realpath "$2")
output=$(realpath -m "$3")
revision=75dbc1e9ace6c70d3d1b94df7c283efe1de7effc
java_bin="${JAVA_HOME:?Set JAVA_HOME to the fixture build JDK}/bin"

if [ "$(git -C "$checkout" rev-parse HEAD)" != "$revision" ]; then
  echo "The HEV checkout does not match the pinned revision." >&2
  exit 1
fi
if ! grep -qx 'Pkg.Revision = 27.3.13750724' "$ndk/source.properties"; then
  echo "The fixture requires Android NDK r27d." >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
source_dir="$work/source"
stage="$work/aar"
mkdir -p "$source_dir" "$stage/jni" "$work/classes"
git -C "$checkout" archive "$revision" | tar -x -C "$source_dir"
for component in src/core third-part/hev-task-system third-part/lwip third-part/yaml; do
  component_revision=$(git -C "$checkout" rev-parse "$revision:$component")
  mkdir -p "$source_dir/$component"
  git -C "$checkout/$component" archive "$component_revision" | tar -x -C "$source_dir/$component"
done

(
  cd "$source_dir"
  ln -s . jni
  "$ndk/ndk-build" APP_MODULES=hev-socks5-tunnel REV_ID="${revision:0:7}" \
    "APP_CFLAGS=-O3 -ffile-prefix-map=$source_dir=." -j4
)
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
  install -D "$source_dir/libs/$abi/libhev-socks5-tunnel.so" "$stage/jni/$abi/libhev-socks5-tunnel.so"
done
(
  cd "$stage/jni"
  sha256sum -c - <<'CHECKSUMS'
4974ddc90d6feef3091d55bd28daa16e5d089b27270c0dcb3b13c97f8f73e637  arm64-v8a/libhev-socks5-tunnel.so
14aa39e3890884266eb4e2b933874615be84d644781ddba2a4f4f7a492abcec3  armeabi-v7a/libhev-socks5-tunnel.so
fe3a096f53bebcff1e90362e8e9f44d435d9f47987f346e3489d4320e708fa8c  x86/libhev-socks5-tunnel.so
f9cdd4bec34090a9af77ef737432fa8271e020f3bc4f61ce7086a1a1de78a934  x86_64/libhev-socks5-tunnel.so
CHECKSUMS
)
"$java_bin/javac" --release 8 -d "$work/classes" "$source_dir/android/hev/htproxy/TProxyService.java"
"$java_bin/jar" --create --file "$stage/classes.jar" --date=2020-01-01T00:00:00Z -C "$work/classes" .
printf '%s\n' '-keep class hev.htproxy.** { *; }' > "$stage/proguard.txt"
cat > "$stage/AndroidManifest.xml" <<'MANIFEST'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="hev.socks5.tunnel">
  <uses-sdk android:minSdkVersion="29"/>
</manifest>
MANIFEST

python3 - "$stage" "$work/fixture.aar" <<'PYTHON'
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

staging, archive = map(Path, sys.argv[1:])
with ZipFile(archive, "w") as bundle:
    for file in sorted(path for path in staging.rglob("*") if path.is_file()):
        entry = ZipInfo(file.relative_to(staging).as_posix(), (2020, 1, 1, 0, 0, 0))
        bundle.writestr(entry, file.read_bytes(), compress_type=ZIP_DEFLATED)
PYTHON
install -m 0644 "$work/fixture.aar" "$output"
