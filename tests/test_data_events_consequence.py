"""O4: the data-events consequence appears only when data events are absent."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from whodid import report  # noqa: E402

SENTENCE = ("object-level S3, DynamoDB item and SNS message changes cannot be "
            "measured from this management-only export")


def minimal_ctx(present: bool) -> dict:
    attribution = {
        "mode": "named", "named_coverage_available": True, "coverage": "0.5000",
        "attributed_to_named_agent": 2, "non_human_mutating": 4,
        "candidate_role_count": 1, "reason_counts": {"attributed": 2, "shared_role": 2},
        "reasons_by_event": {"e1": "attributed", "e2": "attributed",
                             "e3": "shared_role", "e4": "shared_role"},
        "unused_agent_roles": [], "agent_roles": ["role-01", "role-02"],
    }
    coverage = {
        "data_events": {"present": present, "count": 0,
                        "note": "no data events in this export" if not present else "present"},
        "management_events": {"count": 4, "complete": True},
        "limitations": ["management events only unless a data-event trail was enabled"],
        "warnings": [], "window": {"from": "2026-12-12T05:00:00Z", "to": "2026-12-12T06:00:00Z"},
        "regions": ["us-east-1"],
    }
    events = [{"event_id": "e1", "event_name": "PutObject", "mutation_class": "create",
               "is_mutating": True, "error_code": None, "event_source": "s3.amazonaws.com",
               "principal": {"role_name": "role-01", "type": "AssumedRole", "is_human": False}}]
    return report.build(attribution, coverage, events)


class DataEventsConsequenceTests(unittest.TestCase):
    def test_sentence_when_absent_in_md_and_html(self):
        ctx = minimal_ctx(present=False)
        md = report.render_md(ctx)
        html = report.render_html(ctx)
        self.assertIn(SENTENCE, md)
        self.assertIn("S3, DynamoDB item and SNS message", html)
        self.assertIn("management-only export", html)

    def test_sentence_absent_when_present(self):
        ctx = minimal_ctx(present=True)
        md = report.render_md(ctx)
        html = report.render_html(ctx)
        self.assertNotIn(SENTENCE, md)
        self.assertNotIn("management-only export", html)

    def test_scoped_numbers_unchanged_by_the_sentence(self):
        ctx = minimal_ctx(present=False)
        md = report.render_md(ctx)
        self.assertIn("50.00%", md)
        self.assertIn("2 of 4", md)


if __name__ == "__main__":
    unittest.main()
