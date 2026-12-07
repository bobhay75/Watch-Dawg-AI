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
  # Absolute source and toolchain paths otherwise change the ELF build IDs.
  "$ndk/ndk-build" APP_MODULES=hev-socks5-tunnel REV_ID="${revision:0:7}" \
    "APP_CFLAGS=-O3 -ffile-prefix-map=$source_dir=. -ffile-prefix-map=$ndk=/android-ndk-r27d" -j4
)
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
  install -D "$source_dir/libs/$abi/libhev-socks5-tunnel.so" "$stage/jni/$abi/libhev-socks5-tunnel.so"
done
(
  cd "$stage/jni"
  sha256sum -c - <<'CHECKSUMS'
0fd00a5ab2c8c1266f97a5cd8894bd6eab15a93aaeab0e550b07d441f9661c5e  arm64-v8a/libhev-socks5-tunnel.so
e420ac2d4f153a9c2619d237637b812af367d80e486be111d34797f6561c4fc4  armeabi-v7a/libhev-socks5-tunnel.so
7d2e47cf8f21b3e835ae2f060ea3df1368cdd032b7341d270d7c11d3560b6a85  x86/libhev-socks5-tunnel.so
b85b9044525f1766096add275f56bcf28ad2d106fc938d11ceb06de8699ee485  x86_64/libhev-socks5-tunnel.so
CHECKSUMS
)
"$java_bin/javac" --release 8 -d "$work/classes" "$source_dir/android/hev/htproxy/TProxyService.java"
printf '%s\n' '-keep class hev.htproxy.** { *; }' > "$stage/proguard.txt"
cat > "$stage/AndroidManifest.xml" <<'MANIFEST'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="hev.socks5.tunnel">
  <uses-sdk android:minSdkVersion="29"/>
</manifest>
MANIFEST

python3 - "$work/classes" "$stage" "$work/fixture.aar" <<'PYTHON'
from pathlib import Path
import sys
from zipfile import ZIP_STORED, ZipFile, ZipInfo

classes, staging, archive = map(Path, sys.argv[1:])

def write_entry(bundle, name, data):
    entry = ZipInfo(name, (2020, 1, 1, 0, 0, 0))
    bundle.writestr(entry, data, compress_type=ZIP_STORED)

def write_files(bundle, root):
    for file in sorted(path for path in root.rglob("*") if path.is_file()):
        write_entry(bundle, file.relative_to(root).as_posix(), file.read_bytes())

# Store both archives so vendor-specific manifests and compression libraries
# cannot change the fixture bundle's bytes.
with ZipFile(staging / "classes.jar", "w") as jar:
    write_entry(jar, "META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n")
    write_files(jar, classes)
with ZipFile(archive, "w") as bundle:
    write_files(bundle, staging)
PYTHON
printf '%s  %s\n' 2568dc70a4ed3bb0efea297cc19e1191fd75ba8f686eefb795d29c833aa249d2 "$work/fixture.aar" \
  | sha256sum -c -
install -m 0644 "$work/fixture.aar" "$output"
