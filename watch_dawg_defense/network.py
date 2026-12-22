"""Offline per-host flow analysis. No peer lookups, packet capture, or automatic learning.

Callers supply a separate, known-clean reference set. Scores measure novelty
relative to that reference, never the probability of a compromise. The model
assumes consistent flow aggregation intervals and telemetry units.
"""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from heapq import nsmallest
from math import ceil, dist, log2
from statistics import correlation, median

MIN_BASELINE = 24
MAX_PER_HOST = 256
MAX_ROWS = 20000  # per input, including any non-flow rows
K = 3
MIB = 1024 * 1024
FEATURES = ("bytes_out", "bytes_in", "connections")


def _rows(items, seen, ignored):
    """Validate normalized fields without reading decisions, labels or payloads."""
    for i, row in enumerate(items, 1):
        if i > MAX_ROWS:
            raise ValueError(f"Network analysis input exceeds {MAX_ROWS} rows")
        if not isinstance(row, dict) or not isinstance(row.get("kind"), str):
            raise ValueError(f"Expected a normalized event at row {i}")
        if row["kind"] != "flow":
            ignored["non_flow"] += 1
            continue
        for field in ("id", "ts", "peer", "host"):
            value = row.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError(f"Invalid {field} in flow row {i}")
        if row["id"] in seen:
            raise ValueError("Duplicate flow id within or across the two inputs")
        seen.add(row["id"])
        for field in FEATURES:
            value = row.get(field)
            minimum = 1 if field == "connections" else 0
            if type(value) is not int or not minimum <= value < 2**64:
                raise ValueError(f"Invalid {field} in flow row {i}")
        try:
            stamp = datetime.fromisoformat(row["ts"].replace("Z", "+00:00"))
            if stamp.utcoffset() != timedelta(0):
                raise ValueError
        except ValueError:
            raise ValueError(f"Expected UTC timestamp in flow row {i}") from None
        yield stamp, row


def _quantile(values, q):
    """Nearest-rank empirical quantile."""
    return sorted(values)[ceil(q * len(values)) - 1]


def _features(row):
    # A few bytes of housekeeping traffic should not dominate the distance.
    return (log2(1 + row["bytes_out"] / 4096), log2(1 + row["bytes_in"] / 4096),
            log2(1 + row["connections"]))


def _scaled(vector, scales):
    return tuple(value / scale for value, scale in zip(vector, scales))


def _distance(point, dataset, exclude=None):
    return nsmallest(K, (dist(point, other) for i, other in enumerate(dataset)
                         if i != exclude))[-1]


def _contrast(row):
    # When load moves all three channels together, an isolated jump can
    # stand out even inside a host's overall range.
    x = [log2(1 + row[key]) for key in FEATURES]
    return tuple(1.5 * v - sum(x) / 2 for v in x)


def _context(rows):
    if len(rows) < 48:
        return None
    channels = list(zip(*([log2(1 + r[key]) for key in FEATURES] for r in rows)))
    pairs = [correlation(a, b) for i, a in enumerate(channels) for b in channels[i+1:]
             if min(a) != max(a) and min(b) != max(b)]
    if len(pairs) < 2 or median(pairs) < 0.30:
        return None
    groups = defaultdict(list)
    residuals = []
    for row in rows:
        vector = _contrast(row)
        residuals.append(vector)
        groups[row["peer"].casefold().rstrip(".")].append(vector)
    centers = tuple(map(median, zip(*residuals)))
    margins = tuple(max(1.5, 3.5 * 1.4826 * median(abs(x - center) for x in column))
                    for center, column in zip(centers, zip(*residuals)))
    # Recurrent destinations can have a distinct send/receive mix. Only
    # recognize an offset supported by at least six clean observations.
    offsets = {peer: tuple(map(median, zip(*sample))) for peer, sample in groups.items()
               if len(sample) >= 6}
    return centers, margins, offsets


def _contrast_score(row, context):
    if context is None:
        return 0.0
    centers, margins, offsets = context
    ref = offsets.get(row["peer"].casefold().rstrip("."), centers)
    return max((v - c) / m for v, c, m in zip(_contrast(row), ref, margins))


def _fit(rows):
    vectors = [_features(row) for row in rows]
    # A floor of one doubling prevents division by zero on steady hosts.
    scales = tuple(max(1.0, (_quantile(axis, .75) - _quantile(axis, .25)) / 1.349)
                   for axis in zip(*vectors))
    # Downweight short / nearly idle connections without teaching the model
    # from the review batch. Only the activity above this floor is compared.
    lower = tuple(_quantile(axis, .25) for axis in zip(*vectors))
    points = [_scaled(tuple(max(x, lo) for x, lo in zip(v, lower)), scales) for v in vectors]
    distances = [_distance(point, points, i) for i, point in enumerate(points)]
    center = median(distances)
    mad = median(abs(d - center) for d in distances)
    cutoff = max(3.5, 1.2 * _quantile(distances, .95), center + 5 * 1.4826 * mad)
    # A recurring high-volume job creates a second cluster. A new transfer
    # can be close to that cluster and still exceed every historical value.
    # Estimate a one-sided outbound envelope, wider for noisier hosts.
    out_max = max(v[0] for v in vectors)
    raw_out = [log2(1 + row["bytes_out"]) for row in rows]
    out_band = max(0.60, (_quantile(raw_out, .75) - _quantile(raw_out, .25)) / 3)
    return {
        "out_max": out_max,
        "context": _context(rows),
        "lower": lower,
        "out_band": out_band,
        "upper": tuple(_quantile(axis, .95) for axis in zip(*vectors)),
        "scales": scales,
        "points": points,
        "cutoff": cutoff,
        "peers": {r["peer"].casefold().rstrip(".") for r in rows},
        "out_p95": _quantile([r["bytes_out"] for r in rows], .95),
        "connections_p95": _quantile([r["connections"] for r in rows], .95),
    }


def _analyze(row, fit, scores, findings):
    vector = _features(row)
    clipped = tuple(max(x, lo) for x, lo in zip(vector, fit["lower"]))
    distance = _distance(_scaled(clipped, fit["scales"]), fit["points"])
    cutoff = fit["cutoff"]
    # Low-volume tails (e.g. nearly idle windows) can be very far from
    # their neighbours. Only escalate novelty involving increased activity.
    elevated = any(x > hi for x, hi in zip(vector, fit["upper"]))
    knn = distance / cutoff if elevated else 0.0
    excess = (max(0.0, vector[0] - fit["out_max"]) / fit["out_band"]
              if row["bytes_out"] >= MIB else 0.0)
    contrast = _contrast_score(row, fit["context"])
    strength = max(knn, excess, contrast)
    basis = ("workload_contrast" if contrast == strength else
             "outbound_envelope" if excess == strength else "neighbor_distance")
    score = strength / (1 + strength)
    new_peer = row["peer"].casefold().rstrip(".") not in fit["peers"]
    scores.append({"event_id": row["id"], "score": score, "distance": distance,
                   "new_peer": new_peer, "host": row["host"], "knn_ratio": knn,
                   "outbound_excess": excess, "workload_contrast": contrast})

    def flag(rule, severity, summary, **details):
        findings.append({"rule": rule, "severity": severity, "event_ids": [row["id"]],
                         "host": row["host"], "summary": summary,
                         "new_peer": new_peer, **details})

    # Separate, transparent tail rules. These do not depend on the ML score.
    if row["bytes_out"] >= max(MIB, 8 * fit["out_p95"]):
        severity = "high" if new_peer and row["bytes_out"] >= 16 * MIB else "medium"
        flag("net_outbound_spike", severity,
             f"Sent {row['bytes_out']:,} bytes in one flow. Host baseline 95th "
             f"percentile was {fit['out_p95']:,} bytes. Check for scheduled transfers.",
             observed=row["bytes_out"], baseline_p95=fit["out_p95"])
    if row["connections"] >= max(64, 8 * fit["connections_p95"]):
        flag("net_connection_spike", "medium",
             f"Recorded {row['connections']:,} connections. Host baseline 95th "
             f"percentile was {fit['connections_p95']:,}. Review workload changes.",
             observed=row["connections"], baseline_p95=fit["connections_p95"])
    if strength > 1.0:
        flag("net_ml_novelty", "medium",
             "The combination of sent bytes, received bytes and connections is "
             "unusual for this host. Verify the activity with its owner.",
             score=score, distance=distance, distance_cutoff=cutoff,
             basis=basis)


def analyze_network(baseline, flows):
    """Fit from past reference events only, then score supplied observations.

    Reject malformed or duplicate flow events and excessive inputs. A missing,
    short or chronologically overlapping history leaves an observation explicitly
    unscored. The function accepts iterables, without mutating caller inputs.
    """
    seen = set()
    ignored = Counter()
    history = defaultdict(list)
    for stamp, row in _rows(baseline, seen, ignored):
        history[row["host"]].append((stamp, row))

    fits = {}
    hosts = {}
    for host, records in sorted(history.items()):
        records.sort(key=lambda r: (r[0], r[1]["id"]))
        hosts[host] = {"available": len(records), "used": 0,
                       "latest_utc": records[-1][0].isoformat()}
        if len(records) < MIN_BASELINE:
            continue
        sample = [row for _, row in records[-MAX_PER_HOST:]]
        fit = _fit(sample)
        fits[host] = fit
        hosts[host].update(used=len(sample), distance_cutoff=fit["cutoff"],
                           contrast_enabled=fit["context"] is not None,
                           scales=list(fit["scales"]), out_p95=fit["out_p95"],
                           log_out_max=fit["out_max"], log_out_margin=fit["out_band"],
                           connections_p95=fit["connections_p95"])

    findings, scores, unscored = [], [], []
    for stamp, row in _rows(flows, seen, ignored):
        host = row["host"]
        if host not in history:
            reason = "no_baseline"
        elif host not in fits:
            reason = "insufficient_baseline"
        elif stamp <= history[host][-1][0]:
            reason = "overlapping_baseline"
        else:
            _analyze(row, fits[host], scores, findings)
            continue
        unscored.append({"event_id": row["id"], "host": host, "reason": reason})

    return {
        "findings": findings,
        "scores": scores,
        "model": {
            "name": "per_host_knn_contrast_v3", "k": K, "features": list(FEATURES),
            "training": "Known-clean baseline only, newest rows per host",
            "minimum_baseline": MIN_BASELINE, "max_per_host": MAX_PER_HOST,
            "max_rows_per_input": MAX_ROWS, "hosts": hosts,
            "transform": "log2(1 + value / unit), units 4096, 4096, 1, lower clipped at p25 and divided by max(1, IQR / 1.349)",
            "score_threshold": 0.5,
            "calibration": "Baseline kth-neighbor distances excluding self. Cutoff is max(3.5, 1.2*p95, median + 5*1.4826*MAD).",
            "upper_tail": "Consider kNN only above a feature p95. At >=1 MiB sent, also compare log2 outbound growth above the maximum to max(0.60, one third of IQR of log2(1+bytes_out)).",
            "contrast": "For correlated channels with >=48 windows, compare log feature minus other log mean to peer or host median, margin max(1.5, 3.5 scaled MAD).",
            "score_meaning": "Peak ratio / (1 + peak ratio). Above 0.5 flags increased activity. Not a probability.",
            "coverage": {"observations": len(scores) + len(unscored),
                         "scored": len(scores), "unscored": len(unscored),
                         "reasons": dict(Counter(item["reason"] for item in unscored)),
                         "ignored_non_flow": ignored["non_flow"],
                         "trained_hosts": len(fits),
                         "reference_rows_omitted_by_cap": sum(max(0, len(r) - MAX_PER_HOST)
                                                              for r in history.values())},
            "unscored": unscored,
        },
    }
