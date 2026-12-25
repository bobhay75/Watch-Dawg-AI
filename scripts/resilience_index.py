"""Build a static research preview from the explicitly reviewed public case list.

Run python3 scripts/resilience_index.py --output-dir <new-directory>. No network
access or live diagnostics are required. Review citations and privacy before
adding a new record digest below. Increment its revision on correction, preserve
the prior Git version and bump VERSION for every new edition.
"""
from __future__ import annotations

import argparse
from datetime import date
from hashlib import sha256
from html import escape
import json
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from . import defense_learning as learning
else:
    import defense_learning as learning

VERSION = "0.1.0"
EDITION = date(2026, 12, 25)
TITLE = "Watch-Dawg Resilience Index"
LIMITS = ("Research preview of selected historical cases. This sample cannot measure national "
          "coverage, incident frequency, risk rankings or the effectiveness of installed defenses.")
CONTACT = "https://bobsome1.com/"
FIELDS = ("id", "sector", "date", "date_kind", "cause", "observations", "summary", "sources")
# Canonical UTF-8 JSON of the exact reviewed fields. Do not generate this approval
# list from the current ledger at build time. New and changed records require review.
APPROVED = {
    "US-ENERGY-20210507": (1, "6d1ec6dcf85a1358c45fe3af5217cd0058bbd11dd147f32158ebc303e80e368e"),
    "US-RESORT-20230912": (1, "85b9a70d9894ae49a4e306f340c4b86d0fdf4ec810ab407b752b7a5f1d5495ee"),
    "US-HEALTH-20240221": (1, "efc7a013f9002904a032d83a188fd6d3d1229e9b025b9fa66029689a9b376d9e"),
    "US-COMMS-20240222": (1, "7e37eae5cb43003294bc3b3fe79866a3120c3732f9287078a712b07460305d74"),
    "US-HEALTH-20240508": (1, "d97e9fa9b3145c77fecbf39c9c481e0cf92c3048c3c7e8884051d1c05df80307"),
    "US-TRANSPORT-20240824": (1, "f3f52a882e0eabf9ea0273990c4a1b51239a20017c00bccbda77a8c48e370eb8"),
    "US-WATER-20241003": (1, "8e6b13e86e5ca85df1b04fcc36d1c561932b47ae906a53dd2d59bb6e5e7ac200"),
}
PUBLISHERS = {"www.gao.gov": "GAO", "www.hsgac.senate.gov": "Senate committee",
              "www.finance.senate.gov": "Senate testimony", "www.sec.gov": "SEC filing",
              "about.ascension.org": "Ascension", "www.portseattle.org": "Port of Seattle",
              "docs.fcc.gov": "FCC"}
CLASSES = {"cyber": "Cyber incident", "non_cyber": "Non-cyber disruption", "unknown": "Cause unknown"}
THEMES = {"service_interruption": "Service interruption", "ransomware": "Ransomware",
          "mfa_gap": "Multifactor authentication gap", "configuration_error": "Configuration error",
          "data_acquisition": "Data acquisition"}


def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()


def reviewed_index(cases):
    lessons = learning.lessons(cases, EDITION)
    records = {}
    for row in cases:
        uid = row["id"]
        if set(row) != set(FIELDS) or uid not in APPROVED:
            raise ValueError("record or field outside public release")
        revision, expected = APPROVED[uid]
        raw = json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        if sha256(raw).hexdigest() != expected:
            raise ValueError("record changed since public review")
        records[uid] = {**row, "revision": revision, "record_sha256": expected,
                        "citation": f"{TITLE}, {uid}, revision {revision}, edition {VERSION}.",
                        "path": f"cases/{uid}.json"}
    if records.keys() != APPROVED.keys():
        raise ValueError("public release is missing records")
    return {"version": VERSION, "edition_date": EDITION.isoformat(), "title": TITLE,
            "scope": LIMITS, "contact": CONTACT, "counts": lessons["unique_cases_by_class"],
            "cases": sorted(records.values(), key=lambda x: (x["date"], x["id"]), reverse=True)}


def openapi(index):
    string = {"type": "string"}
    uri = {"type": "string", "format": "uri"}
    day = {"type": "string", "format": "date"}

    def obj(fields):
        return {"type": "object", "properties": fields, "required": sorted(fields), "additionalProperties": False}

    def get(operation, schema):
        return {"operationId": operation, "responses": {"200": {"description": LIMITS,
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/" + schema}}}}}}

    read = get("getCase", "Case")
    read["parameters"] = [{"name": "id", "in": "path", "required": True,
                           "schema": {"type": "string", "enum": sorted(APPROVED)}}]
    read["responses"]["404"] = {"description": "No public record at that path."}
    case = obj({"id": {"type": "string", "enum": sorted(APPROVED)}, "revision": {"type": "integer", "minimum": 1},
                "path": string, "citation": string, "sector": string, "date": day, "summary": string,
                "date_kind": {"type": "string", "enum": ["disclosed", "disruption", "identified"]},
                "cause": {"type": "string", "enum": sorted(CLASSES)},
                "sources": {"type": "array", "items": uri, "minItems": 1},
                "observations": {"type": "array", "minItems": 1, "items": {"type": "string", "enum": sorted(THEMES)}},
                "record_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"}})
    collection = obj({"title": string, "version": string, "edition_date": day, "scope": string, "contact": uri,
                      "counts": obj({key: {"type": "integer", "minimum": 0} for key in index["counts"]}),
                      "cases": {"type": "array", "items": {"$ref": "#/components/schemas/Case"}}})
    return {"openapi": "3.1.0", "info": {"title": TITLE, "version": VERSION, "description": LIMITS},
            "servers": [{"url": "./"}], "paths": {"/index.json": {"get": get("getIndex", "Index")},
                                                  "/cases/{id}.json": {"get": read}},
            "components": {"schemas": {"Case": case, "Index": collection}}}


STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#f6f6ef;color:#162f32;font:1rem/1.56 system-ui,sans-serif;overflow-wrap:anywhere}
header{background:#10383a;color:white;border-bottom:5px solid #dfac57}
main,section,footer{max-width:64rem;margin:auto;padding:2rem clamp(1rem,5vw,3rem)}
a{color:#006557;text-underline-offset:4px}
a:hover,a:focus-visible{background:#fff2bf;color:#123}
small,.flag{font-size:.77rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase}
small{color:#ade4d2}
h1,h2,p{margin:0 0 .75rem}
h1{font:normal clamp(2.3rem,6vw,4.2rem)/1.05 Georgia,serif;letter-spacing:-.03em;margin:.8rem 0}
h2{font-size:1.35rem;line-height:1.25}
header p{max-width:65ch;color:#d9efec}
nav,.links,.meta,.stats{display:flex;flex-wrap:wrap;gap:.6rem 1.3rem;align-items:center}
.stats{margin-top:1.5rem}
.stats strong{font-size:1.5rem;margin-right:.2rem;color:#ffcf83}
nav{padding-bottom:1.2rem}
article,aside{border:1px solid #ceded8;background:white;padding:clamp(1rem,3vw,1.6rem);border-radius:12px;margin:0 0 1.2rem}
aside{background:#e8f2eb}
article:target{outline:3px solid #95712d}
.meta{font-size:.88rem;color:#4d6465;margin-bottom:.8rem;justify-content:space-between}
.flag{color:#006659}
.non_cyber{border-left:5px solid #c3781e}
.non_cyber .flag{color:#8c5108}
.tag{display:inline-block;padding:.2rem .55rem;margin:0 .3rem .3rem 0;border-radius:4px;background:#edf3ef;font-size:.84rem}
.links{border-top:1px solid #e1e7e3;margin-top:.7rem;padding-top:.65rem;font-size:.93rem}
details{margin-top:.7rem;font-size:.92rem}
summary{cursor:pointer;font-weight:650}
footer{border-top:1px solid #ccd7d3;padding-top:1rem}
@media print{article{break-inside:avoid}header,small,header p,.stats strong{background:white;color:#123}}
"""


def card(record):
    uid, category = record["id"], record["cause"]
    citations = []
    for i, source in enumerate(record["sources"], 1):
        label = PUBLISHERS[urlsplit(source).netloc]
        citations.append(f'<a href="{escape(source)}">{i}. {escape(label)}</a>')
    tags = "".join(f'<span class="tag">{escape(THEMES[tag])}</span>' for tag in record["observations"])
    return f"""<article id="{escape(uid)}" class="{escape(category)}">
<div class="meta"><span class="flag">{escape(CLASSES[category])}</span>
<span>{escape(record["date_kind"].capitalize())} · <time>{escape(record["date"])}</time></span></div>
<h2>{escape(record["sector"])}</h2><p>{escape(record["summary"])}</p><div>{tags}</div>
<div class="links"><strong>Sources</strong> {" ".join(citations)}</div>
<details><summary>Cite {escape(uid)} · Rev. {record["revision"]}</summary>
<p>{escape(record["citation"])}</p>
<a href="#{escape(uid)}">Section link</a> · <a href="{escape(record["path"])}">Case JSON</a></details>
</article>"""


def page(index):
    counts = index["counts"]
    stats = "".join(f'<span><strong>{n}</strong> {escape(CLASSES[k].lower())}{"s" if n != 1 else ""}</span>'
                    for k, n in sorted(counts.items()))
    records = "\n".join(map(card, index["cases"]))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{TITLE} · Research preview</title><style>{STYLE}</style></head>
<body><header><section><small>Watch-Dawg &nbsp; / &nbsp; Research preview &nbsp; / &nbsp; v{VERSION}</small>
<h1>Resilience Index</h1><p>{LIMITS}</p>
<div class="stats"><span><strong>{len(index["cases"])}</strong> cases</span>{stats}</div></section></header>
<main><nav aria-label="Index resources"><a href="#method">Method</a><a href="index.json">All cases · JSON</a>
<a href="openapi.json">OpenAPI</a><a href="{CONTACT}">Contact Watch-Dawg</a></nav>
<aside><h2>Did an outage mean a cyberattack?</h2>
<p>The <a href="#US-COMMS-20240222">wireless outage</a> and the
<a href="#US-HEALTH-20240221">health clearinghouse disruption</a> both interrupted service.
The source records establish different causes. Compare the two before assigning a cause to another disruption.</p></aside>
{records}
<aside id="method"><h2>How to use this edition</h2>
<p>The lab reviewed a selected set of public records. Each case has one ID even when several sources describe it.
Dates refer to identification, disclosure or disruption as labeled. Observations can overlap.
Missing details remain unknown. Sources may change after publication.</p>
<p>To cite a case, expand its citation and include the source links and the edition.
Corrections keep the ID and increment the revision. The JSON digest identifies the reviewed record.
This static edition contains no live monitoring or private customer data.</p></aside></main>
<footer>Edition {VERSION} · {EDITION.isoformat()} · <a href="{CONTACT}">bobsome1.com</a></footer></body></html>
""".encode()


def export(output_dir):
    index = reviewed_index(json.loads(learning.CATALOG.read_bytes()))
    files = {"index.json": encode(index), "index.html": page(index), "openapi.json": encode(openapi(index))}
    files.update({row["path"]: encode(row) for row in index["cases"]})
    target = Path(output_dir)
    if target.is_symlink():
        raise ValueError("symlink output directory")
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        entries = {p.relative_to(target).as_posix(): p for p in target.rglob("*")}
        if (set(entries) != set(files) | {"cases"} or any(p.is_symlink() for p in entries.values())
                or any(not entries[k].is_file() or entries[k].read_bytes() != data for k, data in files.items())):
            raise ValueError("use a clean directory for a new edition")
    else:
        (target / "cases").mkdir()
        for name, data in files.items():
            with (target / name).open("xb") as f:
                f.write(data)
    return len(files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    print(f"Verified {export(parser.parse_args().output_dir)} public research preview files.")
