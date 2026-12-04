import csv
import json
import logging
import os
from pprint import pprint
from pathlib import Path

import pytest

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


IMPORTED_LIST = {
    "hostnames": lambda host: host["hostnames"],
    "host_tags": lambda host: host["tags"],
    "service_tags": lambda host: host["services"][0]["tags"],
    "refs": lambda host: ref_names(service_vuln(host)),
    "cve": lambda host: service_vuln(host)["cve"],
    "tags": lambda host: service_vuln(host)["tags"],
    "policyviolations": lambda host: service_vuln(host)["policyviolations"],
}
TWO_VALUES = ["CVE-2021-1234", "CVE-2022-5678"]


@pytest.mark.parametrize("column", LIST_COLUMNS)
class TestEveryListColumn:
    def test_python_list(self, tmp_path, column):
        host = import_row(tmp_path, **{column: repr(TWO_VALUES)})

        assert IMPORTED_LIST[column](host) == TWO_VALUES

    def test_comma_separated_text_is_split_and_logged(self, tmp_path, caplog, column):
        with caplog.at_level(logging.WARNING):
            host = import_row(tmp_path, **{column: ", ".join(TWO_VALUES)})

        assert IMPORTED_LIST[column](host) == TWO_VALUES
        assert f"Column {column} isn't a list" in caplog.text

    def test_literal_that_is_not_a_list_is_kept_as_text(self, tmp_path, caplog, column):
        with caplog.at_level(logging.WARNING):
            host = import_row(tmp_path, **{column: "5"})

        # The plugin base only keeps values that look like a CVE id in the cve list.
        assert IMPORTED_LIST[column](host) == ([] if column == "cve" else ["5"])
        assert f"Column {column} isn't a list" in caplog.text

    def test_empty_is_an_empty_list(self, tmp_path, column):
        host = import_row(tmp_path, **{column: ""})

        assert IMPORTED_LIST[column](host) == []


class TestListColumns:
    def test_refs_from_the_faraday_export_keep_their_dicts(self, tmp_path):
        host = import_row(tmp_path, refs="[{'type': 'other', 'name': 'https://ref'}]")

        assert service_vuln(host)["refs"] == [{"type": "other", "name": "https://ref"}]

    def test_literal_that_is_not_a_list_or_number_is_kept_as_text(self, tmp_path):
        host = import_row(tmp_path, tags="1.5", host_tags="{'a': 1}", hostnames="None")

        assert service_vuln(host)["tags"] == ["1.5"]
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

    def test_too_complex_literal_is_kept_as_text(self, tmp_path):
        host = import_row(tmp_path, hostnames=TOO_COMPLEX_LITERAL)

        assert host["hostnames"] == [TOO_COMPLEX_LITERAL]


class TestCustomFields:
    def test_too_complex_custom_field_keeps_the_raw_value(self, tmp_path):
        host = import_row(tmp_path, cf_note=TOO_COMPLEX_LITERAL)

        assert service_vuln(host)["custom_fields"]["note"] == TOO_COMPLEX_LITERAL

    @pytest.mark.parametrize("literal", ["{1, 2}", "1j", "b'raw'", "1e999", "[{1, 2}]"])
    def test_literal_without_a_json_form_keeps_the_raw_value(self, tmp_path, literal):
        host = import_row(tmp_path, cf_note=literal)

        assert service_vuln(host)["custom_fields"]["note"] == literal


class TestOptionalVulnColumns:
    def test_minimal_report_has_every_field_the_server_requires(self, tmp_path):
        path = tmp_path / "report.csv"
        path.write_text("ip,name,desc\n10.0.0.1,Vuln,Description\n")
        plugin = FaradayCSVPlugin()

        plugin.processReport(path)

        vuln = json.loads(plugin.get_json())["hosts"][0]["vulnerabilities"][0]
        assert vuln["confirmed"] is False
        assert vuln["impact"] == {"accountability": False, "confidentiality": False,
                                  "availability": False, "integrity": False}

    def test_short_row_imports_with_false_booleans(self, tmp_path):
        path = tmp_path / "report.csv"
        path.write_text("ip,name,desc,confirmed,impact_integrity,web_vulnerability\n10.0.0.1,Vuln,Description\n")
        plugin = FaradayCSVPlugin()

        plugin.processReport(path)

        vuln = json.loads(plugin.get_json())["hosts"][0]["vulnerabilities"][0]
        assert vuln["confirmed"] is False
        assert vuln["impact"]["integrity"] is False
        assert vuln["type"] == "Vulnerability"

    @pytest.mark.parametrize("value, expected", [("TRUE", True), ("true", True), (" True ", True),
                                                 ("False", False), ("yes", False), ("", False)])
    def test_confirmed_column(self, tmp_path, value, expected):
        host = import_row(tmp_path, confirmed=value)

        assert service_vuln(host)["confirmed"] is expected


class TestRefsWithoutAJsonForm:
    def test_ref_dict_with_a_set_is_kept_as_text(self, tmp_path):
        host = import_row(tmp_path, refs="[{'name': {1}}]")

        assert ref_names(service_vuln(host)) == ["{'name': {1}}"]
