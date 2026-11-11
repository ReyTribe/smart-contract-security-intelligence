import json

from scsi.knowledge.sources.base import DocRef
from scsi.knowledge.sources.solodit import SoloditSource


def test_solodit_parse_keeps_tags_finders_and_top_category_and_tolerates_missing_relations():
    rich = {"slug": "s1", "impact": "HIGH", "title": "T", "content": "c", "firm_name": "Sherlock", "protocol_name": "P",
            "report_date": "2025-01-02T00:00:00", "issues_issuetagscore": [{"tags_tag": {"title": "Flash Loan"}}, {"tags_tag": None}],
            "issues_issue_finders": [{"wardens_warden": {"handle": "0x52"}}, {"wardens_warden": None}],
            "protocols_protocol": {"protocols_protocolcategoryscore": [
                {"protocols_protocolcategory": {"title": "Dexes"}, "score": 0.2},
                {"protocols_protocolcategory": {"title": "Lending"}, "score": 0.9}]}}
    bare = {"slug": "s2", "impact": "LOW", "title": "U", "content": "d", "firm_name": "Cyfrin", "protocol_name": "Q",
            "issues_issuetagscore": None, "issues_issue_finders": None, "protocols_protocol": None}
    ref = DocRef(external_id="p", fetch_url="", url="", title="", version=None, extra={"page": 1})
    reports = {r.firm: r for r in SoloditSource().parse(ref, json.dumps({"findings": [rich, bare]})).reports}
    assert reports["Sherlock"].categories == ["lending"] and reports["Sherlock"].report_date == "2025-01-02"
    assert reports["Sherlock"].findings[0].source_tags == ["flash-loan"]
    assert reports["Sherlock"].findings[0].finders == ["0x52"]
    assert reports["Cyfrin"].categories == [] and reports["Cyfrin"].findings[0].source_tags == []
