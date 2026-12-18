from datetime import date
from unittest import TestCase
from unittest.mock import Mock
from reconcile_openai import compare


class Costs(TestCase):
    def run_report(self, pages):
        read = Mock(side_effect=pages)
        report = compare("proj_demo", date(2024, 1, 1), 250000, read)
        self.assertEqual(read.call_args.args[0]["page"], "second")
        return report

    def page(self, project="proj_demo", more=False):
        return dict(data=[dict(start_time=1704067200, end_time=1704153600,
                               results=[dict(project_id=project, amount=dict(currency="usd", value="0.15"))])],
                    has_more=more, next_page="second")

    def test_pagination_and_exact_amounts(self):
        self.assertEqual(self.run_report([self.page(more=True), self.page()])["difference_usd"], "0.05")

    def test_unattributed_or_incomplete_never_matches(self):
        for pages in [[self.page("proj_other")], [dict(data=[], has_more=False)],
                      [self.page(more=True), self.page(more=True)]]:
            with self.assertRaises(ValueError):
                self.run_report(pages)
