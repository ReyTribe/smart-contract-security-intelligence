import json

from scsi.knowledge.sources import SOURCES, sherlock_contests
from scsi.knowledge.sources.base import DocRef

REPORT = """# Issue H-1: Anyone can drain the vault via donation

Source: https://github.com/sherlock-audit/2025-09-acme-judging/issues/12

## Found by
alice, bob

## Summary
The vault prices shares from its raw balance.

# Issue M-1: Rewards stop accruing for low decimal tokens

Source: https://github.com/sherlock-audit/2025-09-acme-judging/issues/3

## Summary
Rounding to zero.
"""


class FakeHttp:
    def __init__(self, pages):
        self.pages = pages

    def text(self, url, **kwargs):
        return self.pages.get(url)


def test_registered_and_sequential():
    assert SOURCES["sherlock-contests"] is sherlock_contests.SherlockContestsSource
    assert sherlock_contests.SherlockContestsSource.workers == 1


def test_discovery_keeps_finished_public_contests(monkeypatch):
    monkeypatch.setattr(sherlock_contests, "MIN_INTERVAL", 0)
    api = sherlock_contests.API
    http = FakeHttp({
        f"{api}/contests?page=1": json.dumps({"next_page": 2, "items": [
            {"id": 1, "title": "Acme", "status": "FINISHED", "private": False, "ends_at": 10},
            {"id": 2, "title": "Secret", "status": "FINISHED", "private": True},
            {"id": 3, "title": "Live", "status": "RUNNING", "private": False}]}),
        f"{api}/contests?page=2": json.dumps({"next_page": None, "items": [
            {"id": 4, "title": "Beta", "status": "FINISHED", "private": False}]}),
    })
    assert [r.external_id for r in sherlock_contests.SherlockContestsSource().discover(http)] == ["1", "4"]


def test_report_is_parsed_and_already_ingested_contests_are_skipped(monkeypatch):
    monkeypatch.setattr(sherlock_contests, "MIN_INTERVAL", 0)
    source = sherlock_contests.SherlockContestsSource()
    ref = DocRef("1", f"{sherlock_contests.API}/contests/1", "u", "Acme")
    http = FakeHttp({ref.fetch_url: json.dumps({"title": "Acme", "ends_at": 10, "report": REPORT,
                                                "scope": [{"repo": "acme/vault"}]})})

    monkeypatch.setattr(sherlock_contests, "_already_ingested", lambda repo: False)
    report = source.parse(ref, source.fetch(http, ref)).reports[0]
    assert report.protocol == "Acme" and report.report_date == "2025-09-01" and report.scope_repo == "acme/vault"
    assert [(f.local_id, f.title) for f in report.findings] == [
        ("H-1", "Anyone can drain the vault via donation"), ("M-1", "Rewards stop accruing for low decimal tokens")]

    monkeypatch.setattr(sherlock_contests, "_already_ingested", lambda repo: repo == "2025-09-acme-judging")
    skipped = source.fetch(http, ref)
    assert skipped.startswith(sherlock_contests.SKIP_MARK) and source.parse(ref, skipped).reports == []


def test_contest_without_a_report_is_not_fetched(monkeypatch):
    monkeypatch.setattr(sherlock_contests, "MIN_INTERVAL", 0)
    ref = DocRef("9", f"{sherlock_contests.API}/contests/9", "u", "Empty")
    http = FakeHttp({ref.fetch_url: json.dumps({"title": "Empty", "report": None})})
    assert sherlock_contests.SherlockContestsSource().fetch(http, ref) is None
