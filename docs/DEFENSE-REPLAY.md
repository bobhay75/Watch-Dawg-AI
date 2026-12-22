# Watch-Dawg offline defense review

The Sentinel CLI can review exported evidence from systems you own. It does no live collection, remote probing, incident attribution, account blocking or package installation. The operator supplies access policies, history, and trusted package records. The access check uses exact account names, so an approved account used by someone else can pass.

## Run the example

Use a fresh checkout, Python 3.12, and a private working directory. The offline analyzer needs no hosted AI service. Install the pinned version parser before disconnecting. The full Sentinel command also needs its existing dependencies. Commands below are for Linux, from the repository root.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r watch_dawg_defense/requirements.txt -r sentinel/requirements.txt
umask 077
mkdir -p local-data/defense
python -m watch_dawg_defense analyze fixtures/defense/case.json --output local-data/defense/demo.json
python -m watch_dawg_defense verify fixtures/defense/case.json local-data/defense/demo.json
python -m sentinel.cli --config fixtures/defense/sentinel.json --state local-data/defense/demo-state.json
```

The six demo records are in reverse time order. Expect six findings and two time links. A fictional visitor signs in after three failures, a file fingerprint changes, and traffic increases. One of two example package versions matches a supplied advisory. These observations do not establish that the same person caused the events. The demo records use synthetic data. Reports refuse to overwrite an existing output path.

## Review your own exports

Start a new case with a UTC calendar date, empty events and a reviewed allowlist. Keep records outside version control. Never put credentials or private locations in case fields. The full report includes event IDs, actor labels, file aliases and peer addresses. Treat those as sensitive.

```json
{"as_of":"2026-12-22","policy":{"access":{"workstation":["operator"]}},"events":[]}
```

Save that example as local-data/defense/start.json and adapt the date and owner policy. The following commands illustrate importing two private exports. The import creates a **new** case on each pass. Use the same observation intervals and account spelling across sources.

```bash
cd local-data/defense
export PYTHONPATH=../..
python -m watch_dawg_defense import-log start.json history.log --baseline --format zeek --host workstation --output trained.json
python -m watch_dawg_defense import-log trained.json recent.log --format zeek --host workstation --output traffic.json
python -m watch_dawg_defense import-log traffic.json auth.log --format openssh --host workstation --output case.json
python -m watch_dawg_defense analyze case.json --output report.json
```

- Use Zeek conn.log JSON lines already filtered to **one originating IP** per export. Required fields include ts (Unix seconds), id.orig_h, id.resp_h, orig_bytes and resp_bytes. Each row counts as one connection. For rate analysis, supply normalized windows containing counts for equal time spans. Mixed origins are refused. A single connection record cannot reveal aggregate rate.
- Use ISO timestamps with explicit offsets and OpenSSH Accepted/Failed entries, one machine per export. Unrecognized lines count toward coverage gaps. Inspect skipped counts. Reusing the same source bytes is rejected. Each import retains the source digest and row numbers. Keep original logs separately for independent validation.
- For normalized events see [the example](../fixtures/defense/case.json). Times use known UTC offsets with up to six fractional digits. Add file records with an asset alias and SHA-256, plus a trusted reference in policy.files[host][asset]. Unlisted hosts and unreferenced assets create gaps. An explicit empty allowlist denies every success. A missing allowlist leaves authorization unknown.
- The analyzer caps JSON input at 16 MiB, reports at 64 MiB and each event stream at 20,000 rows. Each import is bounded at 8 MiB, 20,000 lines and 64 KiB per line. Split larger cases along defensible time boundaries, preserving history and checking boundary effects.
- The model uses only earlier operator-reviewed history, at least 24 and at most the newest 256 records per host. It compares log-scaled traffic to its third nearest neighbor, measures excess outbound growth, and compares channels when at least 48 reference windows support correlated activity. A separate pair of rules checks high outbound volume and connection counts. A score above 0.5 flags novelty. Scores are not probabilities. Short or overlapping history leaves windows explicitly unscored. A compromised baseline, changes in workload or different sample intervals can distort results.
- Three or more prior failed sign-ins in ten minutes before a success generate a review signal. A flagged transfer or changed file within 15 minutes of a success can link by host and actor. A time tie never proves order. Simple chronological links do not prove identity, intent, or impact.
- Inventory checks compare exact PyPI and stable npm versions to the operator's snapshot. [Two examples](../fixtures/defense/advisories.json) use public [Requests](https://github.com/advisories/GHSA-9hjg-9r4m-mvj7) and [Lodash](https://github.com/advisories/GHSA-35jh-r3h4-6jhm) records. Ranges include introduced and exclude fixed. The local stale warning starts after 30 days relative to as_of. No match establishes safety. Refresh and authenticate the source before acting.

## Evidence and remediation

Save the printed receipt separately in trusted storage. Verify replays the original bytes and compares the complete report. Use the original software release. Collections from different versions or numerical environments may not reproduce identical bytes. These are unsigned digests. If a person replaces both the input and the report, independent retention of the receipt matters.

```bash
python -m watch_dawg_defense verify case.json report.json --receipt "$SAVED_RECEIPT"
python -m watch_dawg_defense harden report.json
python -m watch_dawg_defense harden report.json --approve "$APPROVAL_SHA256"
python -m watch_dawg_defense guard case.json report.json --receipt "$SAVED_RECEIPT"
```

The two remediation options are alternatives. The first previews permissions and approves one exact snapshot. The guard command automatically removes group and other permissions from one owner report only after verifying its bytes against the source case and independently saved receipt. Both require POSIX descriptor support and refuse links, foreign owners and special files. Use a trusted local directory with writers stopped. Existing open handles stay open. No restore to broader permissions is performed.

For Sentinel, select one trusted defense_root and a direct child JSON filename. Only owner mode is accepted. Use a stable target ID per evidence stream. Raw events stay out of Sentinel state. Current rule groups are stateful. Changed evidence generates an event. A missing group stays open until a complete subsequent review omits it and the operator supplies its exact previous evidence_hash in the target's reviewed_absent map keyed by the lower-case rule name. This acknowledges the group, without proving the underlying incident was resolved. Review the full case for individual changes. The generic confidence field on these Sentinel summaries is a fixed review placeholder.

## Reproduce performance

```bash
python -m unittest discover -s tests -p 'test_wd*.py' -v
python -m validation.defense_proof
python -m validation.defense_replicates
```

The local exercise transfers bytes over pairs of UNIX sockets inside one process, alters a temporary file and secures a disposable report. The remaining performance exercises use simulated event streams with truth labels outside the model input. The first three workloads informed development. The 3,960-window transfer exercise was first evaluated after freezing the detector. Future runs are regression checks. Its 20 repeats vary seeds only. These results do not establish operational performance.

In the held-out exercise, 211 of 270 deviations produced alerts. There were 59 misses and three false positives across 3,570 ordinary windows. Another 120 windows had uncertain labels and were excluded, including 34 alerts. The model caught all 45 major changes. Moderate increases accounted for 58 of the 59 misses. Keep human review in the loop and validate against independently labeled owner data before considering deployment.
