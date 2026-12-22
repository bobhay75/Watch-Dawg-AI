"""Collect the five primary evaluation receipts without changing any input."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import sys

from . import defense_confirm, defense_holdout, defense_load, defense_local, defense_transfer

ROOT = Path(__file__).resolve().parents[1]


def run():
    if not __debug__:
        raise RuntimeError("Run without Python optimization so all assertions execute")
    paths = sorted([*(ROOT / "watch_dawg_defense").glob("*.py"),
                    *(ROOT / "validation").glob("defense_*.py"),
                    ROOT / "sentinel" / "defense_watch.py", ROOT / "sentinel" / "cli.py"])
    proof = {"python": platform.python_version(),
             "sources": {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
                         for p in paths},
             "initial_exercise": defense_holdout.run(),
             "stress_replay": defense_load.run(),
             "mixed_replay": defense_confirm.run(),
             "held_out": defense_transfer.run(),
             "local_io": defense_local.run()}
    for matrix in (proof["initial_exercise"]["policy"], proof["initial_exercise"]["network"],
                   *proof["stress_replay"]["metrics"].values(), proof["mixed_replay"]["net_all"],
                   proof["held_out"]["net_all"]):
        count = sum(matrix[k] for k in ("tp", "fp", "fn", "tn"))
        if count != matrix.get("scored", matrix.get("eligible", matrix.get("events"))):
            raise RuntimeError("Inconsistent benchmark accounting")
    return proof


if __name__ == "__main__":
    json.dump(run(), sys.stdout, sort_keys=True, allow_nan=False, indent=2)
    print()
