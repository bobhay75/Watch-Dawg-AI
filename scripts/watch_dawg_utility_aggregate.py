"""Public aggregate-only Missouri/Ozarks electric reliability evidence.

This diagnostic reads an operator-published current-status page and an official
statewide daily brief. Supplemental checks use direct utility news indexes and
Power Out Map county totals. The optional public browser check reads only the visible utility summary.
No individual outage records, customer addresses,
facility lists, account portals, or undocumented map endpoints are collected.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from html.parser import HTMLParser
import re
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zoneinfo import ZoneInfo


SPP_URL = "https://www.spp.org/grid-conditions"
SEMA_URL = "https://sema.dps.mo.gov/newspubs/docs/dailybriefs.pdf"
WRVEC_PUBLIC_URL = "https://www.whiteriver.org/outages/"
AMEC_PUBLIC_URL = "https://outages.amec.org/outages/maps?embedded"
SPRINGFIELD_PUBLIC_URL = "https://www.cityutilities.net/outagemap"
BULLETIN_URLS = {
    "white_river": "https://www.whiteriver.org/about-us/media-room/news-release-library/",
    "springfield": "https://www.cityutilities.net/m/NewsFlash?cat=6",
}
# https://poweroutmap.com/api/ and Census county FIPS. No map layers.
# Supplemental area totals may cover many providers. Never infer a particular
# cooperative count from its namesake county or combine overlapping sources.
COUNTIES = {"29209": "Stone", "29213": "Taney", "29009": "Barry", "29225": "Webster",
            "29119": "McDonald", "29145": "Newton",
            "29077": "Greene", "29167": "Polk", "29097": "Jasper", "29043": "Christian"}
COUNTY_API = "https://poweroutmap.com/api/v1/outages/counties/"
SUPPLEMENTAL_URLS = set(BULLETIN_URLS.values()) | {COUNTY_API + fips for fips in COUNTIES}
MAX_HTML_BYTES = 2_000_000
MAX_PDF_BYTES = 24_000_000
MAX_PDF_TEXT = 4_000_000
SNAPSHOT_MAX_AGE_HOURS = 36
LOCAL_TZ = ZoneInfo("America/Chicago")
COOPS = ("White River Valley", "Ozark Electric", "Southwest", "Barry County", "Webster County", "New-Mac Electric")
OTHER_COOPS = (
    "Atchison-Holt", "Barton County", "Black River", "Boone County", "Callaway County",
    "Central MO", "Citizens", "Co-Mo", "Consolidated", "Crawford Electric", "Cuivre River",
    "Farmers’ Electric", "Gascosage", "Grundy County", "Howard County", "Howell-Oregon",
    "Intercounty", "Laclede Electric", "Lewis County", "Macon", "Missouri Rural", "N. Central MO",
    "Osage Valley", "Ozark Border", "Pemiscot-Dunklin", "Platte-Clay", "Ralls County",
    "Sac Osage", "Se-Ma-No", "SEMO", "Three Rivers", "Tri County", "United", "West Central",
)
SYSTEMS = ("City of Springfield", "Liberty Utilities")
OTHER_SYSTEMS = ("Ameren", "City of Columbia", "Greater KCMO Energy")
_SPACE = re.compile(r"\s+")
_INTEGER = r"(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)"
_DATE_TIME = re.compile(
    r"\bConditions\s+as\s+of\b\s*:?\s*(\d{1,2}/\d{1,2}/\d{4})\s+(\d{1,2}:\d{2})\s*(AM|PM)\b",
    re.IGNORECASE,
)


def _clean(text):
    return _SPACE.sub(" ", text).strip()


def _is_https_host(url, host):
    parsed = urlparse(url)
    return (
        parsed.scheme == "https"
        and parsed.hostname == host
        and parsed.port is None
        and parsed.username is None
        and parsed.password is None
    )


class _SameHostRedirect(HTTPRedirectHandler):
    def __init__(self, host):
        self.host = host
        self.remaining = 2

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if (self.remaining <= 0 or not _is_https_host(newurl, self.host)
                or (self.host not in {"www.spp.org", "sema.dps.mo.gov"} and newurl not in SUPPLEMENTAL_URLS)):
            raise ValueError("refused redirect outside the source host or bound")
        self.remaining -= 1
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, limit, expected_content):
    """Single bounded public GET, never following a cross-host redirect."""
    host = urlparse(url).hostname
    if url not in {SPP_URL, SEMA_URL} | SUPPLEMENTAL_URLS or not _is_https_host(url, host):
        raise ValueError("unapproved source URL")
    opener = build_opener(_SameHostRedirect(host))
    request = Request(url, headers={
        "User-Agent": "Watch-Dawg public aggregate evidence research",
        "Accept": expected_content,
    })
    # The publisher reuses one PDF URL. Ask caches to revalidate on every
    # run. Only the printed table timestamps determine observation age.
    if url == SEMA_URL:
        request.add_header("Cache-Control", "no-cache")
    with opener.open(request, timeout=8 if url in SUPPLEMENTAL_URLS else 20) as response:
        actual_type = response.headers.get_content_type()
        if actual_type != expected_content:
            raise ValueError("unexpected content type: " + actual_type)
        raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("source response exceeded bounded byte limit")
        return raw, {
            "final_url": response.geturl(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
            "last_modified_header": response.headers.get("Last-Modified"),
        }


class _Headings(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.headings = []
        self.heading_tag = None

    def handle_starttag(self, tag, attrs):
        if re.fullmatch(r"h[1-6]", tag) and self.heading_tag is None:
            self.heading_tag = tag
            self.parts = []

    def handle_endtag(self, tag):
        if tag == self.heading_tag:
            self.headings.append(_clean("".join(self.parts)))
            self.heading_tag = None
            self.parts = []

    def handle_data(self, data):
        if self.heading_tag is not None:
            self.parts.append(data)


def _classify_operator_status(status):
    lower = status.casefold()
    if lower.startswith(("baseline normal operating conditions", "normal operations", "normal operating conditions")):
        return "normal_as_published"
    if lower.startswith(("weather advisory", "resource advisory", "conservative operations advisory")):
        return "advisory_as_published"
    if lower.startswith("energy emergency alert"):
        return "energy_emergency_as_published"
    if lower.startswith("restoration event"):
        return "restoration_as_published"
    return "unknown_published_status"


def parse_spp(html):
    parser = _Headings()
    parser.feed(html)
    if not any(h.casefold() == "current grid conditions" for h in parser.headings):
        raise ValueError("operator page did not have the expected current-conditions heading")
    # Ignore old advisory text entirely; only current documented headings count.
    matches = {"east": set(), "west": set()}
    for heading in parser.headings:
        match = re.fullmatch(r"(East|West)\s+BAA\s*:\s*(.{1,200})", heading, re.IGNORECASE)
        if match:
            matches[match[1].lower()].add(match[2])
    if any(len(values) != 1 for values in matches.values()):
        raise ValueError("operator status absent or conflicting")
    result = {}
    for area, values in matches.items():
        status = next(iter(values))
        classification = _classify_operator_status(status)
        if classification == "unknown_published_status":
            raise ValueError("unrecognized operator status; do not infer normal operation")
        result[area] = {"status_text": status, "classification": classification}
    return result


def _pdf_to_text(raw, *, layout=True):
    if not raw.startswith(b"%PDF-"):
        raise ValueError("official daily brief is not a PDF")
    if len(raw) > MAX_PDF_BYTES:
        raise ValueError("bounded PDF input exceeded byte limit")
    executable = shutil.which("pdftotext")
    primary_error = None
    if executable:
        try:
            proc = subprocess.run(
                [executable, "-f", "1", "-l", "60"] + (["-layout"] if layout else ["-raw"]) + ["-enc", "UTF-8", "-", "-"],
                input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True,
            )
            if len(proc.stdout) > MAX_PDF_TEXT:
                raise ValueError("bounded PDF extraction exceeded text size limit")
            return proc.stdout.decode("utf-8", errors="strict"), "pdftotext-layout" if layout else "pdftotext-raw"
        except (OSError, subprocess.SubprocessError) as exc:
            primary_error = type(exc).__name__
    if not importlib.util.find_spec("pypdf"):
        reason = ("pdftotext failed: " + primary_error) if primary_error else "pdftotext unavailable"
        raise RuntimeError(reason + "; optional pypdf " + ("layout" if layout else "plain") + " extraction unavailable")
    # Optional installed fallback only. Isolate the parser in a subprocess for
    # the same timeout/page cap and enforce output size incrementally. Layout
    # remains the primary extraction; plain-text mode is used only by the
    # restrictive same-page fallback that never parses cooperative counts.
    program = r"""
import io
import sys
from pypdf import PdfReader
pdf = PdfReader(io.BytesIO(sys.stdin.buffer.read()), strict=True)
if pdf.is_encrypted:
    raise ValueError("encrypted daily brief")
limit = int(sys.argv[1])
mode = sys.argv[2]
used = 0
for index in range(min(len(pdf.pages), 60)):
    value = pdf.pages[index].extract_text(extraction_mode=mode)
    raw = ((value or "") + "\f").encode("utf-8")
    used += len(raw)
    if used > limit:
        raise ValueError("bounded PDF extraction exceeded text size limit")
    sys.stdout.buffer.write(raw)
"""
    proc = subprocess.run(
        [sys.executable, "-c", program, str(MAX_PDF_TEXT), "layout" if layout else "plain"], input=raw,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=True,
    )
    if len(proc.stdout) > MAX_PDF_TEXT:
        raise ValueError("bounded PDF extraction exceeded text size limit")
    return proc.stdout.decode("utf-8", errors="strict"), "pypdf-layout" if layout else "pypdf-plain"


def _timestamps(page):
    stamps = set()
    for match in _DATE_TIME.finditer(page):
        value = datetime.strptime(" ".join(match.groups()).upper(), "%m/%d/%Y %I:%M %p")
        local = value.replace(tzinfo=LOCAL_TZ)
        if local.utcoffset() != local.replace(fold=1).utcoffset():
            raise ValueError("ambiguous or nonexistent local conditions timestamp")
        stamps.add(local.astimezone(timezone.utc))
    return stamps


def _timestamp(page):
    stamps = _timestamps(page)
    if len(stamps) != 1:
        raise ValueError("daily brief page lacks an unambiguous conditions timestamp")
    return next(iter(stamps))


def _date_receipt(page, now):
    stamp = _timestamp(page)
    age = (now - stamp).total_seconds() / 3600
    # Reject genuinely future-dated observations; small clock-skew allowance.
    if age < -0.25:
        raise ValueError("future conditions timestamp")
    return {
        "conditions_as_of_utc": stamp.isoformat(),
        "age_hours": round(max(age, 0), 2),
        "freshness": "recent_snapshot" if age <= SNAPSHOT_MAX_AGE_HOURS else "stale_snapshot",
    }


def _numeric(text):
    return int(text.replace(",", ""))


def _row_system(page, label):
    row_pattern = re.compile(
        r"^\s*" + re.escape(label) + r"\s{2,}(" + _INTEGER + r"\+?)\s{2,}(" + _INTEGER
        + r")\s{2,}(" + _INTEGER + r")\s*$",
        re.IGNORECASE,
    )
    matches = {m.groups() for line in page.splitlines() if (m := row_pattern.fullmatch(line))}
    if len(matches) != 1:
        return {"status": "conflicting_values" if len(matches) > 1 else "not_unambiguously_extracted"}
    return _system_counts(next(iter(matches)))


def _system_counts(fields):
    customer_text, outage_text, affected_text = fields
    minimum = customer_text.endswith("+")
    customers, outages, affected = _numeric(customer_text.rstrip("+")), _numeric(outage_text), _numeric(affected_text)
    if (not minimum and affected > customers) or customers == 0:
        return {"status": "invalid_published_aggregate"}
    customer_value = {"customers_minimum": customers, "customer_count_qualifier": "at_least"} if minimum else {"customers": customers}
    return {"status": "aggregate_retrieved", **customer_value, "outages": outages, "customers_affected": affected}


def _row_system_plain(page, label):
    # Exact named record followed by its known official source attribution
    # and a complete three-value line. No positional guesses, no blanks, no
    # matching a different utility's counts, and no cross-page extraction.
    sources = {
        "City of Springfield": "https://outagemap.cityutilities.net/",
        "Liberty Utilities": "https://libertyutilities.com/",
        "Ameren": "https://outagemap.ameren.com/",
        "City of Columbia": "https://como.gov/utilities/electric/power-restoration/",
        "Greater KCMO Energy": "https://outagemap.evergy.com/",
    }
    source = sources.get(label)
    if not source:
        return {"status": "not_unambiguously_extracted"}
    lines = [line.strip() for line in page.splitlines() if line.strip()]
    numbers = re.compile(r"(" + _INTEGER + r"\+?)\s+(" + _INTEGER + r")\s+(" + _INTEGER + r")")
    matches = set()
    name_occurrences = 0
    for index, line in enumerate(lines):
        if line.casefold() == label.casefold():
            name_occurrences += 1
            if index + 2 < len(lines) and lines[index + 1].casefold() == ("Source: " + source).casefold():
                if match := numbers.fullmatch(lines[index + 2]):
                    matches.add(match.groups())
    if len(matches) != 1 or name_occurrences != 1:
        return {"status": "not_unambiguously_extracted"}
    result = _system_counts(next(iter(matches)))
    if result["status"] == "aggregate_retrieved":
        result["row_extraction"] = "plain_same_page_explicit_source_record"
    return result


def _row_coop(page, label):
    # Cooperatives can be in several side-by-side tables. Only the integer
    # immediately following the exact coop label is used. Blank cells remain
    # unknown, never translated to zero or a neighboring row/column value.
    label_pattern = re.compile(r"(?<![A-Za-z\-])" + re.escape(label) + r"(?![A-Za-z\-])", re.IGNORECASE)
    row_pattern = re.compile(r"^[ \t]{2,}(" + _INTEGER + r")(?=[ \t]{2,}|\s*$)")
    values = set()
    present = 0
    for line in page.splitlines():
        for match in label_pattern.finditer(line):
            # "N. Central MO" is its own published label, not a duplicate of Central MO.
            if label == "Central MO" and re.search(r"\bN[.]\s+$", line[:match.start()], re.I):
                continue
            present += 1
            number = row_pattern.match(line[match.end():])
            if number:
                values.add(_numeric(number[1]))
    if present > 1 and len(values) <= 1:
        return {"status": "ambiguous_duplicate_label"}
    if len(values) == 1:
        return {"status": "aggregate_retrieved", "reported_outage_value": next(iter(values))}
    if len(values) > 1:
        return {"status": "conflicting_values"}
    return {"status": "no_numeric_value_displayed" if present else "not_unambiguously_extracted"}


def _find_page_index(pages, title):
    # In the PowerPoint-exported PDF the slide title may share its rendered
    # line with a date/timestamp in an adjacent text box. Only consider the
    # first 12 nonempty lines and a whole title field, not a mention lower in
    # a table, footnote, or unrelated narrative.
    title_re = re.compile(r"(?:^|\s{2,})" + re.escape(title) + r"(?:\s{2,}|$)", re.IGNORECASE)
    matches = [
        index for index, p in enumerate(pages)
        if any(title_re.search(line.strip()) for line in [row for row in p.splitlines() if row.strip()][:12])
    ]
    if len(matches) != 1:
        raise ValueError("expected one daily brief page headed " + title)
    return matches[0]


def parse_sema(text, now, *, fallback_text=None):
    if now.tzinfo is None:
        raise ValueError("observation time must be timezone-aware")
    pages = text.split("\f")
    fallback_pages = fallback_text.split("\f") if fallback_text is not None else []
    result = {}
    for key, title, labels, reader in (
        ("cooperatives", "Electric Cooperative Outages", COOPS, _row_coop),
        ("systems", "Electrical System Outages", SYSTEMS, _row_system),
    ):
        try:
            index = _find_page_index(pages, title)
            page = pages[index]
            plain = None
            if fallback_pages:
                try:
                    if _find_page_index(fallback_pages, title) == index:
                        plain = fallback_pages[index]
                except ValueError:
                    pass
            explicit_stamps = _timestamps(page)
            stamp_page = page
            # A conflicting or future explicit layout timestamp is never
            # overwritten. For a missing match, use only the same titled page
            # with its own unambiguous explicit Conditions as of timestamp.
            if not explicit_stamps and plain is not None:
                stamp_page = plain
            receipt = _date_receipt(stamp_page, now)
            receipt["timestamp_extraction"] = "layout" if stamp_page is page else "plain_same_titled_page"
            extras = OTHER_SYSTEMS if key == "systems" else OTHER_COOPS
            rows = {label: reader(page, label) for label in labels + extras}
            if key == "systems" and plain is not None and _timestamps(plain) == {_timestamp(stamp_page)}:
                for label, row in rows.items():
                    if row["status"] == "not_unambiguously_extracted":
                        candidate = _row_system_plain(plain, label)
                        if candidate["status"] == "aggregate_retrieved":
                            rows[label] = candidate
            # Expanded state context cannot change the original Ozarks denominator.
            def coverage(names):
                gaps = {name: rows[name]["status"] for name in names if rows[name]["status"] != "aggregate_retrieved"}
                return {"requested": len(names), "numeric": len(names) - len(gaps), "gaps": gaps}
            result[key] = {**receipt, "status": "published_snapshot",
                           "aggregates": {name: rows[name] for name in labels},
                           "additional_aggregates": {name: rows[name] for name in extras},
                           "row_coverage": {"original": coverage(labels), "statewide": coverage(labels + extras)}}
        except ValueError as exc:
            result[key] = {"status": "unavailable", "reason": str(exc)}
    return result



class _Bulletins(HTMLParser):
    """Read only dated releases from two official indexes. Never follow the links."""
    def __init__(self, provider):
        super().__init__(convert_charrefs=True)
        self.provider = provider
        self.base = BULLETIN_URLS[provider]
        self.anchor = None
        self.parts = []
        self.rows = []
        self.pending = None
        self.context = ""

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if not href or len(href) > 512:
            return
        linked = urljoin(self.base, href)
        url = urlparse(linked)
        pattern = (r"/press_release/[a-z0-9-]+/?" if self.provider == "white_river"
                   else r"/m/newsflash/home/detail/[0-9]+/?")
        if (_is_https_host(linked, urlparse(self.base).hostname) and not url.query and not url.fragment
                and re.fullmatch(pattern, url.path, re.I)):
            self.anchor = linked
            self.parts = []
            self.pending = None

    def handle_data(self, data):
        if self.anchor is not None:
            self.parts.append(data)
        elif self.pending:
            self.context = (self.context + " " + data)[-180:]
            posted = re.search(r"City Utilities News Release\s+Posted on\s+([A-Za-z]+ \d{1,2}, \d{4})\b",
                               _clean(self.context), re.I)
            if posted:
                self.rows.append((self.pending[0], posted[1], self.pending[1]))
                self.pending = None

    def handle_endtag(self, tag):
        if tag != "a" or self.anchor is None:
            return
        title = _clean(" ".join(self.parts))
        if self.provider == "white_river":
            dated = re.fullmatch(r"([A-Za-z]+ \d{1,2}, \d{4}) (.{1,400})", title)
            if dated:
                self.rows.append((self.anchor, dated[1], dated[2]))
        elif 0 < len(title) <= 400:
            self.pending = (self.anchor, title)
            self.context = ""
        self.anchor = None
        self.parts = []


def bulletin_summary(provider, raw, now):
    parser = _Bulletins(provider)
    parser.feed(raw.decode("utf-8"))
    parser.close()
    today = now.astimezone(LOCAL_TZ).date()
    dates, matches = {}, []
    for link, label, title in parser.rows:
        published = datetime.strptime(label, "%B %d, %Y").date()
        if published > today or (link in dates and dates[link] != published):
            raise ValueError("conflicting or future publication date")
        if link in dates:
            continue
        dates[link] = published
        if (today - published).days <= 2 and re.search(
                r"\b(outages?|restor(?:e|ed|ation)|interruptions?|blackouts?|storm|scams?|fraud|cybersecurity)\b",
                title, re.I):
            matches.append({"published_date_ct": str(published), "url_sha256": hashlib.sha256(link.encode()).hexdigest()})
    if not dates:
        raise ValueError("no verified dated provider headlines")
    return {"status": "retrieved", "dated_bulletins": len(dates), "latest_publication_date": str(max(dates.values())),
            "recent_topic_matches": len(matches), "review_only": matches[:8],
            "limits": "Provider index sample. Date is publication day in Central time. Headline matches are for review only. No incident or outage count inferred."}


def county_summary(fips, raw, now):
    payload = json.loads(raw)
    data, meta = payload["data"], payload["meta"]
    if ("error" in payload or meta.get("source") != "Power Out Map" or data["state"] != "MO"
            or data["fips"] != fips or data["name"] not in {COUNTIES[fips], COUNTIES[fips] + " County"}):
        raise ValueError("county or provider mismatch")
    observed = datetime.fromisoformat(meta["updated"].replace("Z", "+00:00"))
    if observed.tzinfo is None or not -300 <= (now - observed).total_seconds() <= 5400:
        raise ValueError("stale, future or undated county data")
    out, total = data["customers_out"], data["customers"]
    if type(out) is not int or type(total) is not int or not (0 <= out <= total and total > 0):
        raise ValueError("invalid county figures")
    return {"status": "retrieved", "county": COUNTIES[fips], "state": "MO", "fips": fips,
            "observed_at_utc": observed.astimezone(timezone.utc).isoformat(),
            "customers_out": out, "customers": total, "source": "Power Out Map", "source_url": "https://poweroutmap.com/",
            "limits": "Unofficial reporting floor. Same provider as statewide Watch-Dawg, not independent confirmation or a direct utility count."}


def supplemental(now, get, urls, parser, mime):
    result = {}
    for key, url in urls.items():
        row = {"url": url, "status": "unavailable"}
        try:
            raw, receipt = get(url, MAX_HTML_BYTES if mime == "text/html" else 64_000, mime)
            if (receipt.get("final_url") != url or receipt.get("bytes") != len(raw)
                    or receipt.get("sha256") != hashlib.sha256(raw).hexdigest()):
                raise ValueError("source receipt mismatch")
            row.update(receipt)
            row.update(parser(key, raw, now))
        except Exception as exc:
            # Exclude arbitrary response text or exception messages from public output.
            row["error_type"] = type(exc).__name__
            row["reason"] = "validation failed" if "sha256" in row else "retrieval failed"
        result[key] = row
    return result


# The operator links this default county summary from WRVEC_PUBLIC_URL.
# Read visible aggregate labels only. Do not click, change layers, inspect
# requests, use account data, request an unpublished API or store map content.
SUMMARY_URL = "https://whiteriver.outagemap.coop/"
PROVIDER = "White River Valley Electric Cooperative"
OZARK_PUBLIC_URL = "https://www.ozarkelectric.com/outages"
# Public map linked by each operator. Each runs in a separate browser.
PUBLIC_MAPS = {"white_river": (PROVIDER, SUMMARY_URL),
               "ozark_electric": ("Ozark Electric Cooperative", "https://ozarkelectric.outagemap.coop/"),
               "new_mac": ("New-Mac Electric Cooperative", "https://newmac.outagemap.coop/"),
               "webster_electric": ("Webster Electric Cooperative", "https://websterec.outagemap.coop/"),
               "southwest": ("Southwest Electric Cooperative", "https://www.swec.org/outages"),
               "springfield": ("City Utilities of Springfield", "https://outagemap.cityutilities.net/"),
               # Linked by https://sacosage.com/ and https://www.ozarkborder.org/ respectively.
               "sac_osage": ("Sac Osage Electric Cooperative", "https://sacosage.outagemap.coop/"),
               "ozark_border": ("Ozark Border Electric Cooperative", "https://ozarkborder.outagemap.coop/")}
_DENIED = re.compile(r"captcha|access denied|forbidden|verify you are human|just a moment|checking your browser|too many requests", re.I)
_STAMP = re.compile(
    r"(?im)^(?:last (?:update|updated|refresh)|updated|data as of)\s*(?::|at)?\s*"
    r"(\d{1,2}/\d{1,2}/\d{4})[, ]+\s*(\d{1,2}:\d\d(?::\d\d)?)\s*(AM|PM)?[ \t]*(CST|CDT|CT|UTC)?[ \t]*$"
)
_LABEL = {
    "customers_out": r"(?:customers|members|meters) (?:out|affected|without power|interrupted)",
    "customers": r"(?:customers|members|meters) (?:served|tracked)|total (?:customers|members|meters)",
}


def _visible_summary(content, now, *, local_zone=False, provider="white_river"):
    if not content or len(content) > 16000 or _DENIED.search(content):
        raise ValueError("no usable provider view")
    # A multi-service map or an outage reporting page needs an explicit
    # electric summary. Never substitute a water, district or county total.
    if provider in {"springfield", "southwest"}:
        if (not re.search(r"(?im)^\s*(?:system(?: wide)? |total )?electric (?:outages?|outage summary|customers out)\s*$", content)
                or re.search(r"(?i)\b(?:water|district|county|natural gas)\b", content)):
            raise ValueError("unclear electric service scope")
    stamps = _STAMP.findall(content)
    if len(stamps) != 1:
        raise ValueError("no unique provider time")
    day, clock, period, zone = stamps[0]
    if not zone and not local_zone:
        raise ValueError("missing time zone")
    fmt = "%m/%d/%Y " + ("%I" if period else "%H") + ":%M" + (":%S" if clock.count(":") == 2 else "")
    dt = datetime.strptime(day + " " + clock + period, fmt + ("%p" if period else ""))
    zone = zone.upper()
    stamp = dt.replace(tzinfo=timezone.utc if zone == "UTC" else LOCAL_TZ)
    if stamp.utcoffset() != stamp.replace(fold=1).utcoffset() or (zone in ("CDT", "CST") and stamp.tzname() != zone):
        raise ValueError("ambiguous time")
    stamp = stamp.astimezone(timezone.utc)
    if not -300 <= (now - stamp).total_seconds() <= 5400:
        raise ValueError("stale or future time")
    counts = {}
    for field, label in _LABEL.items():
        values = re.findall(r"(?im)^[ \t]*(?:total )?(?:" + label + r")\s*:?\s*(" + _INTEGER + r")[ \t]*$", content)
        if len(values) != 1:
            raise ValueError("missing or duplicate aggregate")
        counts[field] = int(values[0].replace(",", ""))
    if not 0 <= counts["customers_out"] <= counts["customers"] <= 1_000_000 or not counts["customers"]:
        raise ValueError("invalid counts")
    name, url = PUBLIC_MAPS[provider]
    row = {"provider": name, "url": url, "method": "visible_provider_summary",
           "status": "retrieved", "observed_at_utc": stamp.isoformat(), **counts}
    row["sha256"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
    return row


def _layout(text):
    # Fixed vocabulary only, no untrusted strings or map values in diagnostics.
    vocabulary = "customer customers member members meters summary total served tracked affected out outages without power interrupted update updated last refresh reported date time".split()
    mask = []
    for line in text.splitlines()[:100]:
        words = re.findall(r"[a-z]+|[0-9]+|[/,:.%]", line.lower())
        allowed = set(vocabulary + ["as","of","am","pm","ct","cdt","cst","utc","county","areas","system","last","at","on","electric","overall","by","affected","restored","unserved","in","service","report","updated","served"])
        if words and all(w in allowed or w.isdigit() or w in "/,:.%" for w in words):
            mask.append(" ".join("#" if w.isdigit() else w for w in words)[:90])
        if len(mask) >= 22:
            break
    return {"aggregate_layout": mask, "visible_labels": sorted(set(vocabulary).intersection(re.findall(r"[a-z]+", text.lower()))),
            "timestamp_matches": len(_STAMP.findall(text))}


def public_view(url, provider="white_river"):
    # Single-page map navigation may add its own fragment or default view.
    # Only read visible labels on the operator's original HTTPS origin.
    try:
        view = urlparse(url)
        if provider not in PUBLIC_MAPS:
            return False
        target = urlparse(PUBLIC_MAPS[provider][1])
        if provider in {"southwest", "springfield"} and (view.path.rstrip("/") != target.path.rstrip("/") or view.query):
            return False
        return view.scheme == "https" and view.netloc == target.netloc
    except (ValueError, TypeError):
        return False


def _read_summary(provider):
    import time
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    chrome, driver = shutil.which("google-chrome"), shutil.which("chromedriver")
    if not chrome or not driver:
        return {"status": "unavailable", "reason": "missing_browser"}
    options = webdriver.ChromeOptions()
    options.binary_location = chrome
    options.add_argument("--headless=new")
    options.add_argument("--window-size=1440,900")
    options.add_experimental_option("prefs", {"profile.default_content_setting_values.geolocation": 2})
    with webdriver.Chrome(service=Service(executable_path=driver), options=options) as browser:
        browser.set_page_load_timeout(15)
        browser.get(PUBLIC_MAPS[provider][1])
        for _ in range(6):
            if not public_view(browser.current_url, provider):
                return {"status": "unavailable", "reason": "unexpected_destination"}
            visible = browser.find_element(By.TAG_NAME, "body").text
            if _DENIED.search(visible):
                return {"status": "unavailable", "reason": "access_denied"}
            if not public_view(browser.current_url, provider):
                return {"status": "unavailable", "reason": "unexpected_destination"}
            try:
                return _visible_summary(visible, datetime.now(timezone.utc), local_zone=True, provider=provider)
            except ValueError:
                time.sleep(1)
        return {"status": "unavailable", "reason": "unverified_aggregate", **_layout(visible[:16000])}


def direct_summary(provider="white_river"):
    if provider not in PUBLIC_MAPS:
        raise ValueError("Unknown provider")
    import os
    import tempfile
    # Fresh private browser profile, no inherited workflow tokens and no
    # Selenium Manager downloads. The whole check has a hard time limit.
    try:
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--summary-worker", provider],
                                    env={"PATH": os.environ["PATH"], "HOME": home, "TZ": "America/Chicago",
                                         "LANG": "C.UTF-8", "SE_OFFLINE": "true", "SE_AVOID_STATS": "true"},
                                    check=True, timeout=40, capture_output=True)
            return json.loads(result.stdout)
    except Exception as exc:
        return {"status": "unavailable", "reason": "worker_failed", "error_type": type(exc).__name__}


def collect(now, get=fetch, to_text=_pdf_to_text, to_plain_text=None):
    if now.tzinfo is None:
        raise ValueError("observation time must be timezone-aware")
    sources = {}
    try:
        raw, receipt = get(SPP_URL, MAX_HTML_BYTES, "text/html")
        conditions = parse_spp(raw.decode("utf-8", errors="strict"))
        sources["spp"] = {
            "status": "retrieved",
            "url": SPP_URL,
            **receipt,
            "conditions": conditions,
            "limits": "Operator's published East/West balancing-authority status, not local customer outage counts. No independent operator update time is asserted; HTTP Last-Modified is only a retrieval header.",
        }
    except Exception as exc:
        sources["spp"] = {"status": "unavailable", "url": SPP_URL, "reason": f"{type(exc).__name__}: {exc}"[:240]}
    try:
        raw, receipt = get(SEMA_URL, MAX_PDF_BYTES, "application/pdf")
    except Exception as exc:
        sources["sema"] = {"status": "unavailable", "url": SEMA_URL, "reason": f"{type(exc).__name__}: {exc}"[:240]}
    else:
        try:
            extracted = to_text(raw)
            if isinstance(extracted, tuple):
                extracted, engine = extracted
            else:
                engine = "provided_text"
            tables = parse_sema(extracted, now)
            needs_fallback = any(
                table.get("reason") == "daily brief page lacks an unambiguous conditions timestamp"
                or (name == "systems" and any(row["status"] == "not_unambiguously_extracted" for row in {**table.get("aggregates", {}), **table.get("additional_aggregates", {})}.values()))
                for name, table in tables.items()
            )
            fallback_receipt = {}
            if needs_fallback and (to_plain_text is not None or to_text is _pdf_to_text):
                try:
                    plain_result = to_plain_text(raw) if to_plain_text else _pdf_to_text(raw, layout=False)
                    plain, plain_engine = plain_result if isinstance(plain_result, tuple) else (plain_result, "provided_plain_text")
                    tables = parse_sema(extracted, now, fallback_text=plain)
                    fallback_receipt = {"fallback_extraction_engine": plain_engine, "fallback_extraction_status": "retrieved"}
                except Exception as exc:
                    fallback_receipt = {"fallback_extraction_status": "unavailable", "fallback_extraction_reason": f"{type(exc).__name__}: {exc}"[:240]}
            # Keep stale values inspectable without crediting them as recent
            # coverage. Extra statewide rows never fill an original gap.
            required = len(COOPS) + len(SYSTEMS)
            numeric = recent_numeric = 0
            for table in tables.values():
                if table["status"] != "published_snapshot":
                    continue
                count = table["row_coverage"]["original"]["numeric"]
                numeric += count
                if table["freshness"] == "recent_snapshot":
                    recent_numeric += count
            sources["sema"] = {
                "status": "retrieved" if recent_numeric == required else "incomplete",
                "required_row_coverage": {"requested": required, "numeric": numeric, "recent_numeric": recent_numeric},
                "retrieval_status": "retrieved",
                "url": SEMA_URL,
                **receipt,
                "extraction_engine": engine,
                **fallback_receipt,
                "tables": tables,
                "limits": "Official weekday state snapshot of published utility/co-op data; blank and unparseable cells are not zero, and stale snapshots are not current observations.",
            }
        except Exception as exc:
            sources["sema"] = {
                "status": "incomplete", "retrieval_status": "retrieved", "url": SEMA_URL, **receipt,
                "reason": f"{type(exc).__name__}: {exc}"[:240],
            }
    source_states = {source["status"] for source in sources.values()}
    source_execution_status = (
        "retrieved" if source_states == {"retrieved"}
        else "unavailable" if source_states == {"unavailable"}
        else "incomplete"
    )
    return {
        "schema": "watch-dawg-utility-aggregate/v1",
        "observed_at_utc": now.astimezone(timezone.utc).isoformat(),
        "status": "unavailable" if source_execution_status == "unavailable" else "incomplete",
        "source_execution_status": source_execution_status,
        "sources": sources,
        "direct_provider_bulletins": supplemental(now, get, BULLETIN_URLS, bulletin_summary, "text/html"),
        "county_power_context": supplemental(now, get, {k: COUNTY_API + k for k in COUNTIES}, county_summary, "application/json"),
        "direct_utility_coverage": {
            "status": "not_performed",
            "official_public_maps": {
                "White River Valley Electric Cooperative": WRVEC_PUBLIC_URL,
                "Ozark Electric Cooperative": OZARK_PUBLIC_URL,
                "Association of Missouri Electric Cooperatives": AMEC_PUBLIC_URL,
                "City Utilities of Springfield": SPRINGFIELD_PUBLIC_URL,
            },
            "reason": "Interactive maps provide direct utility information, but no documented aggregate machine feed was verified. SEMA is an official secondary snapshot, not a direct live utility reading.",
        },
        "limits": "Aggregate-only public records. No individual outages, addresses, facility data, network probing, or inference of local all-clear. Operator and utility scope are distinct.",
    }


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--summary-worker" and sys.argv[2] in PUBLIC_MAPS:
        try:
            print(json.dumps(_read_summary(sys.argv[2])))
        except Exception as exc:
            print(json.dumps({"status": "unavailable", "reason": "browser_failure", "error_type": type(exc).__name__}))
        raise SystemExit(0)
    argument_parser = argparse.ArgumentParser()
    argument_parser.add_argument("--public-summary", action="store_true")
    argument_parser.add_argument("--output", type=Path, required=True)
    args = argument_parser.parse_args()
    evidence = collect(datetime.now(timezone.utc))
    if args.public_summary:
        # Independent, ephemeral browser profiles. Limit concurrent browsers
        # to two, with a 40-second worker timeout per provider.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            summaries = dict(zip(PUBLIC_MAPS, pool.map(direct_summary, PUBLIC_MAPS)))
        ok = any(row.get("status") == "retrieved" for row in summaries.values())
        evidence["direct_utility_coverage"].update(
            status="public_summary_observed" if ok else "unavailable",
            summary=summaries["white_river"], provider_summaries=summaries,
            reason="Only individual verified providers are covered. No regional total."
            if ok else "No validated direct public total. Do not substitute a county or state estimate.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("UTILITY_AGGREGATE_EVIDENCE " + json.dumps(evidence, sort_keys=True))
    # A run may successfully preserve truthful failed-coverage receipts. Nonzero
    # exit specifically means no source produced an accepted source snapshot.
    raise SystemExit(0 if any(row["status"] == "retrieved" for row in evidence["sources"].values()) else 1)
