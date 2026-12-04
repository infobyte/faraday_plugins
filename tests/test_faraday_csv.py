import csv
import json
import logging
import os
from pprint import pprint
from pathlib import Path

from faraday_plugins.plugins.manager import PluginsManager, ReportAnalyzer
from faraday_plugins.plugins.repo.faraday_csv.plugin import FaradayCSVPlugin

DUMMY_FILES_FOLDER = Path.cwd() / "tests" / "data"

# Python's parser runs out of stack on it and literal_eval raises MemoryError.
TOO_COMPLEX_LITERAL = "-" * 100000 + "1"
LIST_COLUMNS = ["hostnames", "host_tags", "service_tags", "refs", "cve", "tags", "policyviolations"]


def import_row(tmp_path, **columns):
    """Import a one-row Faraday CSV (host, service and vuln) and return the host."""
    row = {"ip": "10.0.0.1", "port": "80", "protocol": "tcp", "service_name": "http",
           "name": "Vuln", "desc": "Description", "severity": "high", "cf_note": ""}
    row.update(columns)
    path = tmp_path / "report.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(row) + [c for c in LIST_COLUMNS if c not in row])
        writer.writeheader()
        writer.writerow(row)
    plugin = FaradayCSVPlugin()
    plugin.processReport(path)
    hosts = json.loads(plugin.get_json())["hosts"]
    assert len(hosts) == 1
    return hosts[0]


def service_vuln(host):
    return host["services"][0]["vulnerabilities"][0]


def ref_names(vuln):
    return [ref["name"] for ref in vuln["refs"]]


def test_boolean_fields_when_uppercase():
    report_filename = DUMMY_FILES_FOLDER / "dummy_faraday_csv_report.csv"

    assert os.path.isfile(report_filename) is True

    plugins_manager = PluginsManager()
    analyzer = ReportAnalyzer(plugins_manager)
    plugin = analyzer.get_plugin(report_filename)

    assert plugin is not None

    plugin.processReport(report_filename)
    plugin_json = json.loads(plugin.get_json())

    # Web Vulnerability
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][0]['confirmed'] is True
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][0]['type'] == 'VulnerabilityWeb'
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][0]['impact']['accountability'] is False
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][0]['impact']['availability'] is False
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][0]['impact']['confidentiality'] is True
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][0]['impact']['integrity'] is False

    # Normal Vulnerability associated to a service
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][1]['confirmed'] is True
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][1]['type'] == 'Vulnerability'
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][1]['impact']['accountability'] is False
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][1]['impact']['availability'] is True
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][1]['impact']['confidentiality'] is True
    assert plugin_json['hosts'][0]['services'][0]['vulnerabilities'][1]['impact']['integrity'] is True

    # Normal Vulnerability
    assert plugin_json['hosts'][0]['vulnerabilities'][0]['confirmed'] is True
    assert plugin_json['hosts'][0]['vulnerabilities'][0]['type'] == 'Vulnerability'
    assert plugin_json['hosts'][0]['vulnerabilities'][0]['impact']['accountability'] is False
    assert plugin_json['hosts'][0]['vulnerabilities'][0]['impact']['availability'] is True
    assert plugin_json['hosts'][0]['vulnerabilities'][0]['impact']['confidentiality'] is True
    assert plugin_json['hosts'][0]['vulnerabilities'][0]['impact']['integrity'] is True


class TestListColumns:
    def test_python_lists_from_the_faraday_export_are_imported(self, tmp_path):
        host = import_row(tmp_path, hostnames="['a.example.com', 'b.example.com']", host_tags="['h1']",
                          service_tags="['s1']", refs="[{'type': 'other', 'name': 'https://ref'}]",
                          cve="['CVE-2021-1234']", tags="['t1', 't2']", policyviolations="['pci']")

        vuln = service_vuln(host)
        assert host["hostnames"] == ["a.example.com", "b.example.com"]
        assert host["tags"] == ["h1"]
        assert host["services"][0]["tags"] == ["s1"]
        assert ref_names(vuln) == ["https://ref"]
        assert vuln["cve"] == ["CVE-2021-1234"]
        assert vuln["tags"] == ["t1", "t2"]
        assert vuln["policyviolations"] == ["pci"]

    def test_comma_separated_values_are_kept_and_logged(self, tmp_path, caplog):
        with caplog.at_level(logging.WARNING):
            host = import_row(tmp_path, hostnames="a.example.com, b.example.com", refs="CVE-1, CVE-2",
                              cve="CVE-2021-1234, CVE-2022-5678", tags="web, internal")

        vuln = service_vuln(host)
        assert host["hostnames"] == ["a.example.com", "b.example.com"]
        assert ref_names(vuln) == ["CVE-1", "CVE-2"]
        assert vuln["cve"] == ["CVE-2021-1234", "CVE-2022-5678"]
        assert vuln["tags"] == ["web", "internal"]
        assert "Column refs isn't a list" in caplog.text

    def test_literal_that_is_not_a_list_is_kept_as_text(self, tmp_path):
        host = import_row(tmp_path, refs="5", tags="1.5", host_tags="{'a': 1}", hostnames="None")

        vuln = service_vuln(host)
        assert ref_names(vuln) == ["5"]
        assert vuln["tags"] == ["1.5"]
        assert host["tags"] == ["{'a': 1}"]
        assert host["hostnames"] == ["None"]

    def test_quoted_string_is_a_one_item_list(self, tmp_path):
        host = import_row(tmp_path, refs="'https://ref, with comma'")

        assert ref_names(service_vuln(host)) == ["https://ref, with comma"]

    def test_non_string_items_are_converted_to_text(self, tmp_path):
        host = import_row(tmp_path, tags="[1, 'x']", refs="[2]")

        vuln = service_vuln(host)
        assert vuln["tags"] == ["1", "x"]
        assert ref_names(vuln) == ["2"]

    def test_empty_columns_are_empty_lists(self, tmp_path):
        host = import_row(tmp_path)

        vuln = service_vuln(host)
        assert host["hostnames"] == []
        assert vuln["refs"] == []
        assert vuln["tags"] == []

    def test_too_complex_literal_is_kept_as_text(self, tmp_path):
        host = import_row(tmp_path, hostnames=TOO_COMPLEX_LITERAL)

        assert host["hostnames"] == [TOO_COMPLEX_LITERAL]


class TestCustomFields:
    def test_too_complex_custom_field_keeps_the_raw_value(self, tmp_path):
        host = import_row(tmp_path, cf_note=TOO_COMPLEX_LITERAL)

        assert service_vuln(host)["custom_fields"]["note"] == TOO_COMPLEX_LITERAL
