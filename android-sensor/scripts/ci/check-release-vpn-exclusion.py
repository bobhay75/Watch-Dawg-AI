"""Verify release archives exclude the emulator-only NetGuard VPN fixtures."""

import argparse
import re
from pathlib import PurePosixPath
from zipfile import ZipFile


def check(artifact):
    with ZipFile(artifact) as archive:
        dex_files = [
            name for name in archive.namelist()
            if re.fullmatch(r"classes[0-9]*\.dex", PurePosixPath(name).name)
        ]
        if not dex_files:
            raise SystemExit(f"{artifact}: no DEX files found")
        for name in dex_files:
            dex = archive.read(name)
            if (b"NetGuardProbeService" in dex or b"Lcom/bobsome1/watchdawg/sensor/NetGuardOwnerVpnService;" in dex
                    or b"com/bobsome1/watchdawg/netguardfixture/" in dex
                    or b"Lcom/bobsome1/watchdawg/sensor/NetGuardOwnerTcpVpnService;" in dex
                    or b"Lcom/bobsome1/watchdawg/sensor/NetGuardOwnerTcpTransport;" in dex
                    or b"Lcom/bobsome1/watchdawg/netguard/NativeNetGuardTunnel;" in dex
                    or b"Lhev/htproxy/TProxyService;" in dex
                    or b"Lcom/bobsome1/watchdawg/sensor/DeepSentinelAdminReceiver;" in dex):
                raise SystemExit(f"{artifact}: debug VPN or Managed preview code found in {name}")
        if any(PurePosixPath(name).name == "libhev-socks5-tunnel.so" for name in archive.namelist()):
            raise SystemExit(f"{artifact}: fixture tunnel library found")
    print(f"{artifact}: debug VPN fixtures excluded")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", nargs="+")
    for artifact in parser.parse_args().artifacts:
        check(artifact)
