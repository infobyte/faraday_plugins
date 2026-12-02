"""
Test cases for the SecurityScorecard CSV plugin
"""

import csv
import json
from pathlib import Path

import pytest

from faraday_plugins.plugins.repo.securityscorecard_csv.plugin import MAX_CSV_FIELD_SIZE, SecScoreCard

DUMMY_FILES_FOLDER = Path.cwd() / "tests" / "data" / "securityscorecard"
CSV_REPORT = DUMMY_FILES_FOLDER / "securityscorecard_issues.csv"


def hosts_by_ip(plugin):
    return {host["ip"]: host for host in json.loads(plugin.get_json())["hosts"]}


def write_report_with_oversized_middle_row(tmp_path):
    with CSV_REPORT.open(newline="") as handle:
        header, first, *_ = list(csv.reader(handle))
    oversized = list(first)
    oversized[header.index("ISSUE ID")] = "2002"
    oversized[header.index("IP ADDRESSES")] = "192.0.2.20"
    oversized[header.index("DATA")] = "x" * (MAX_CSV_FIELD_SIZE + 1)
    last = list(first)
    last[header.index("ISSUE ID")] = "2003"
    last[header.index("IP ADDRESSES")] = "192.0.2.30"
    report = tmp_path / "securityscorecard_oversized.csv"
    with report.open("w", newline="") as handle:
        csv.writer(handle).writerows([header, first, oversized, last])
    return report


class TestSecurityScorecardReport:
    def test_imports_every_issue_with_its_host_address(self):
        plugin = SecScoreCard()
        plugin.processReport(CSV_REPORT)

        hosts = hosts_by_ip(plugin)
        assert set(hosts) == {"192.0.2.10", "https://api.example.test/", "mail.example.test"}
        vuln = hosts["https://api.example.test/"]["vulnerabilities"][0]
        assert vuln["name"] == "Outdated Web Server"
        assert vuln["severity"] == "high"
        assert vuln["external_id"] == "1002"
        assert vuln["cve"] == ["CVE-2017-9798"]

    def test_keeps_multiline_description(self):
        plugin = SecScoreCard()
        plugin.processReport(CSV_REPORT)

        vuln = hosts_by_ip(plugin)["192.0.2.10"]["vulnerabilities"][0]
        assert vuln["desc"] == "Server accepts\nweak cipher suites"

    def test_does_not_dump_the_report_to_stdout(self, capsys):
        SecScoreCard().processReport(CSV_REPORT)

        assert "weak cipher suites" not in capsys.readouterr().out


class TestSecurityScorecardFieldSizeLimit:
    def test_field_over_limit_fails_the_import_instead_of_dropping_rows(self, tmp_path):
        report = write_report_with_oversized_middle_row(tmp_path)

        with pytest.raises(csv.Error, match="field larger than field limit"):
            SecScoreCard().processReport(report)

    def test_restores_the_previous_limit_after_failing(self, tmp_path):
        report = write_report_with_oversized_middle_row(tmp_path)
        previous_limit = csv.field_size_limit()

        with pytest.raises(csv.Error):
            SecScoreCard().processReport(report)

        assert csv.field_size_limit() == previous_limit
