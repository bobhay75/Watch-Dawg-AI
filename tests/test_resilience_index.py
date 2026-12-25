"""Static public case exports. No tokens, browser, or network required."""
from copy import deepcopy
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import resilience_index as publication


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.urls, self.tags = [], [], []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.tags.append(tag)
        if "id" in values:
            self.ids.append(values["id"])
        if "href" in values:
            self.urls.append(values["href"])


class IndexTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "release"
        self.cases = json.loads(publication.learning.CATALOG.read_bytes())

    def test_reproducible_static_release_without_network(self):
        with patch.object(publication.learning, "read_feed", side_effect=AssertionError("network")):
            self.assertEqual(publication.export(self.out), 10)
            self.assertEqual(publication.export(self.out), 10)
            second = self.root / "again"
            publication.export(second)
        contents = lambda root: {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        self.assertEqual(contents(self.out), contents(second))
        index = json.loads((self.out / "index.json").read_bytes())
        self.assertEqual(index["counts"], {"cyber": 6, "non_cyber": 1})
        self.assertEqual(index["contact"], "https://bobsome1.com/")
        self.assertIn("historical", index["scope"])
        self.assertEqual(len(index["cases"]), 7)
        for row in index["cases"]:
            self.assertEqual(row["path"], f"cases/{row['id']}.json")
            self.assertEqual(json.loads((self.out / row["path"]).read_bytes()), row)
            fields = {k: row[k] for k in publication.FIELDS}
            raw = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(row["record_sha256"], sha256(raw).hexdigest())
            self.assertIn(row["id"], row["citation"])
            self.assertIn("revision 1", row["citation"])

    def test_disallow_unreviewed_or_private_fields_and_corrections(self):
        for edit in ({"private_note": "internal"}, {"summary": "unchecked correction"},
                     {"id": "US-OTHER-20210507"}, {"sources": ["https://www.sec.gov/unreviewed"]},
                     {"sources": ["https://www.sec.gov.invalid/report"]}, {"date": "2099-01-01"}):
            cases = deepcopy(self.cases)
            cases[0].update(edit)
            with self.assertRaises(ValueError):
                publication.reviewed_index(cases)
        with self.assertRaisesRegex(ValueError, "missing"):
            publication.reviewed_index(self.cases[1:])

    def test_no_duplicate_or_reordered_case_inflation(self):
        expected = publication.reviewed_index(self.cases)
        self.assertEqual(expected, publication.reviewed_index(self.cases[::-1]+[self.cases[0]]))

    def test_html_links_citations_and_escaping(self):
        index = publication.reviewed_index(self.cases)
        links = Links()
        links.feed(publication.page(index).decode())
        self.assertFalse(set(links.tags) & {"script", "iframe", "img", "form"})
        self.assertIn(publication.CONTACT, links.urls)
        self.assertEqual(len(links.ids), len(set(links.ids)))
        for href in links.urls:
            if href.startswith("#"):
                self.assertIn(href[1:], links.ids)
        for row in index["cases"]:
            self.assertIn(row["id"], links.ids)
            self.assertIn(row["path"], links.urls)
            self.assertTrue(set(row["sources"]).issubset(links.urls))
        case = dict(index["cases"][0], summary='<script>alert("X")</script>', sector="A & B")
        markup = publication.card(case)
        self.assertNotIn("<script>", markup)
        self.assertIn("&lt;script&gt;", markup)
        self.assertIn("A &amp; B", markup)

    def test_only_get_operations_consistent_schema_and_ids(self):
        index = publication.reviewed_index(self.cases)
        spec = publication.openapi(index)
        self.assertEqual(spec["info"]["version"], index["version"])
        self.assertEqual(set(spec["paths"]), {"/index.json", "/cases/{id}.json"})
        self.assertTrue(all(set(path) == {"get"} for path in spec["paths"].values()))
        ids = spec["paths"]["/cases/{id}.json"]["get"]["parameters"][0]["schema"]["enum"]
        self.assertEqual(ids, sorted(row["id"] for row in index["cases"]))
        for name, doc in (("Case", index["cases"][0]), ("Index", index)):
            schema = spec["components"]["schemas"][name]
            self.assertEqual(set(schema["required"]), set(doc))
            self.assertEqual(set(schema["properties"]), set(doc))

    def test_cannot_publish_over_stale_files_or_symlinks(self):
        publication.export(self.out)
        stale = self.out / "cases" / "private.json"
        stale.write_text("untouched")
        with self.assertRaises(ValueError):
            publication.export(self.out)
        self.assertEqual(stale.read_text(), "untouched")
        stale.unlink()
        path = self.out / "index.json"
        path.rename(self.root / "elsewhere")
        path.symlink_to(self.root / "elsewhere")
        with self.assertRaises(ValueError):
            publication.export(self.out)
        other = self.root / "linked"
        other.symlink_to(self.out)
        with self.assertRaises(ValueError):
            publication.export(other)
