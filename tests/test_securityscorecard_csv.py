"""
Test cases for the SecurityScorecard CSV plugin
"""

import json
from pathlib import Path

from faraday_plugins.plugins.repo.securityscorecard_csv.plugin import SecScoreCard

DUMMY_FILES_FOLDER = Path.cwd() / "tests" / "data" / "securityscorecard"
CSV_REPORT = DUMMY_FILES_FOLDER / "securityscorecard_issues.csv"


def hosts_by_ip(plugin):
    return {host["ip"]: host for host in json.loads(plugin.get_json())["hosts"]}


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

