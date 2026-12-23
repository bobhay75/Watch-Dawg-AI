"""Compare public obligation IDs across independent pagination choices."""
from datetime import datetime, timezone
from collections import defaultdict
import json
from fraud_sentinel.source_reconcile import AWARD_ID, TARGET_ID, reconcile
from fraud_sentinel.fresh_watch import get_page
from fraud_sentinel.transactions import normalize_history

def examine(size, count, fetch=get_page):
    seen = defaultdict(list)
    boundaries = []
    def pull(body):
        raw = fetch(body)
        txs = normalize_history(raw, AWARD_ID, size)["transactions"]
        if txs:
            boundaries.append([txs[0]["action_date"], txs[-1]["action_date"]])
        for i, tx in enumerate(txs, 1):
            seen[tx["transaction_id"]].append(dict(page=body["page"], row=i,
                date=tx["action_date"], mod=tx["modification_number"], sha256=tx["sha256"]))
        return raw
    result = reconcile(page_size=size, max_pages=count, fetcher=pull)
    repeats = {k:v for k,v in seen.items() if len(v)>1}
    return dict(size=size, pages=[p["sha256"] for p in result["pages"]],
        complete=result["history_complete"], received=sum(map(len,seen.values())), unique=len(seen),
        dates=boundaries, repeated=repeats, prior_target=seen.get(TARGET_ID,[]),
        target_status=result["status"], fetched_at=datetime.now(timezone.utc).isoformat()), seen

def main():
    samples = {}
    print("PRIOR_TARGET", TARGET_ID, "AWARD", AWARD_ID, flush=True)
    for size, count in ((50,3),(75,2),(10,3),(100,2)):
        info, samples[size] = examine(size,count)
        print("PAGE_CHECK",json.dumps(info, separators=(",",":")),flush=True)
    keys = {TARGET_ID}
    keys.update(k for sample in samples.values() for k,v in sample.items() if len(v)>1)
    for key in sorted(keys):
        print("ID_CHECK",json.dumps({"id":key, "positions":{str(s):a.get(key,[]) for s,a in samples.items()}},separators=(",",":")))
    a,b = set(samples[50]),set(samples[75])
    print("SAME_DEPTH",json.dumps({"common":len(a&b),"only_50":sorted(a-b),"only_75":sorted(b-a),
          "different_content":sum(samples[50][k][0]["sha256"]!=samples[75][k][0]["sha256"] for k in a&b)}))
if __name__ == "__main__":
    main()
