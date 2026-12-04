"""
Test cases for CSV plugins fed malformed CSV: the import must fail instead of keeping the rows before the error.
"""

import csv
import io
import json
from pathlib import Path

import pytest

from faraday_plugins.plugins.repo.appscan_csv.plugin import Appscan_CSV_Plugin
from faraday_plugins.plugins.repo.faraday_csv.plugin import FaradayCSVPlugin, MalformedCSVError
from faraday_plugins.plugins.repo.google_scc_csv.plugin import GoogleSCCCSV
from faraday_plugins.plugins.repo.ip360.plugin import Ip360Parser
from faraday_plugins.plugins.repo.tenableio_csv.plugin import TenableIOCSVExport

DATA = Path.cwd() / "tests" / "data"

# An unquoted carriage return inside a field: csv raises "new-line character seen in unquoted field"
# when the text isn't read with universal newlines (parseOutputString callers pass it as is).
BROKEN_FIELD = "broken\rfield"
# Python's parser runs out of stack on it and literal_eval raises MemoryError.
TOO_COMPLEX_LITERAL = "-" * 100000 + "1"

FARADAY_CSV_HEADER = "ip,hostnames,cf_note,name,desc,severity\n"
APPSCAN_HEADER = (
    "Issue Id,Severity,Issue Type Name,Remediation,Threat Class,Security Risk,Cause,Cwe,Cve,Location,"
    "Date Created,Line,Calling Method,Source File,Resolution,Description\n"
)


def three_lines_with_broken_middle(lines):
    return lines[0] + lines[1] + BROKEN_FIELD + "," + lines[1] + lines[1]


def faraday_csv_report():
    row = "10.0.0.1,,,Vuln,Description,high\n"
    return three_lines_with_broken_middle([FARADAY_CSV_HEADER, row])


def appscan_report():
    # The plugin skips the first 15 lines of the export (report, application and counter attributes).
    preamble = "HCL AppScan on Cloud\n" + "\n" * 14
    row = "id-1,High,Issue,Fix it,Class,Risk,Cause,79,,/app/file.py,2022-06-30T09:42:55Z,1,main,,,Desc\n"
    return preamble + three_lines_with_broken_middle([APPSCAN_HEADER, row])


def fixture_report(path):
    """The fixture's header and first finding, a malformed line and the finding again."""
    text = path.read_text(encoding="utf-8-sig")
    delimiter = max((",", ";"), key=text.splitlines()[0].count)
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    header = next(reader)
    # Some exports (Google SCC) separate findings with empty rows.
    finding = next(row for row in reader if any(row))
    output = io.StringIO()
    writer = csv.writer(output, delimiter=delimiter, lineterminator="\n")
    writer.writerows([header, finding])
    output.write(BROKEN_FIELD + delimiter + "\n")
    writer.writerow(finding)
    return output.getvalue()


def imported_hosts(plugin):
    return json.loads(plugin.get_json())["hosts"]


class TestMalformedRowsFailTheImport:
    @pytest.mark.parametrize("plugin_class, fixture", [
        pytest.param(TenableIOCSVExport, DATA / "tenableio" / "tenableio_csv_export.csv", id="tenableio_csv"),
        pytest.param(GoogleSCCCSV, DATA / "google_scc" / "google_scc_export.csv", id="google_scc_csv"),
    ])
    def test_text_plugins_raise_with_the_line_of_the_malformed_row(self, plugin_class, fixture):
        report = fixture_report(fixture)
        lines_before_error = report.split(BROKEN_FIELD)[0].count("\n")
        plugin = plugin_class()

        with pytest.raises(MalformedCSVError,
                           match=f"after line {lines_before_error}: new-line character seen in unquoted field"):
            plugin.parseOutputString(report)

    @pytest.mark.parametrize("plugin_class, report", [
        pytest.param(FaradayCSVPlugin, faraday_csv_report(), id="faraday_csv"),
        pytest.param(Appscan_CSV_Plugin, appscan_report(), id="appscan_csv"),
    ])
    def test_stream_plugins_raise_with_the_line_of_the_malformed_row(self, plugin_class, report):
        plugin = plugin_class()
        lines = io.StringIO(report)
        if plugin_class is Appscan_CSV_Plugin:
            # Same as its _parse_filename: the CSV starts after the export preamble.
            for _ in range(15):
                next(lines)

        with pytest.raises(MalformedCSVError, match="after line 2: new-line character seen in unquoted field"):
            plugin.parseOutputString(lines)

    def test_ip360_raises_with_the_line_of_the_malformed_row(self):
        header = "IP,OS,NetBIOS Name,NetBIOS Domain,Port,Vulnerability,Vulnerability ID,Risk,Skill,CVSS V2,CVSS V3\n"
        row = "10.0.0.1,Linux,host,domain,80/tcp,Vuln,1,High,Low,5.0,6.0\n"
        parser = Ip360Parser(three_lines_with_broken_middle([header, row]).encode())

        with pytest.raises(MalformedCSVError, match="after line 2: new-line character seen in unquoted field"):
            parser.parse()

    def test_malformed_header_raises(self):
        plugin = TenableIOCSVExport()

        with pytest.raises(MalformedCSVError, match="Malformed CSV header: new-line character"):
            plugin.parseOutputString("IP Address,Na\rme\n10.0.0.1,Vuln\n")

    def test_error_is_a_csv_error_for_callers_that_catch_it(self):
        plugin = TenableIOCSVExport()

        with pytest.raises(csv.Error):
            plugin.parseOutputString(fixture_report(DATA / "tenableio" / "tenableio_csv_export.csv"))

    @pytest.mark.parametrize("plugin_class, report", [
        pytest.param(FaradayCSVPlugin, FARADAY_CSV_HEADER + "10.0.0.1,,,Vuln,Description,high\n", id="faraday_csv"),
        pytest.param(Appscan_CSV_Plugin,
                     "HCL AppScan on Cloud\n" + "\n" * 14 + APPSCAN_HEADER
                     + "id-1,High,Issue,Fix it,Class,Risk,Cause,79,,/app/file.py,,1,main,,,Desc\n",
                     id="appscan_csv"),
    ])
    def test_report_with_invalid_utf8_fails_through_process_report(self, tmp_path, plugin_class, report):
        path = tmp_path / "report.csv"
        path.write_bytes(report.encode() + b"10.0.0.2,\xff\xfe,,Vuln,Description,high\n")
        plugin = plugin_class()

        with pytest.raises(MalformedCSVError, match="'utf-8' codec can't decode"):
            plugin.processReport(path)

    def test_valid_report_still_imports_through_process_report(self, tmp_path):
        path = tmp_path / "report.csv"
        path.write_text(FARADAY_CSV_HEADER + "10.0.0.1,,,Vuln,Description,high\n10.0.0.2,,,Vuln,Description,high\n")
        plugin = FaradayCSVPlugin()

        plugin.processReport(path)

        assert sorted(host["ip"] for host in imported_hosts(plugin)) == ["10.0.0.1", "10.0.0.2"]


class TestFaradayCSVUnparseableValues:
    def test_too_complex_hostnames_import_the_host_without_hostnames(self, tmp_path):
        path = tmp_path / "report.csv"
        path.write_text(FARADAY_CSV_HEADER + f"10.0.0.1,{TOO_COMPLEX_LITERAL},,Vuln,Description,high\n")
        plugin = FaradayCSVPlugin()

        plugin.processReport(path)

        hosts = imported_hosts(plugin)
        assert [host["ip"] for host in hosts] == ["10.0.0.1"]
        assert hosts[0]["hostnames"] == []

    def test_too_complex_custom_field_keeps_the_raw_value(self, tmp_path):
        path = tmp_path / "report.csv"
        path.write_text(FARADAY_CSV_HEADER + f"10.0.0.1,,{TOO_COMPLEX_LITERAL},Vuln,Description,high\n")
        plugin = FaradayCSVPlugin()

        plugin.processReport(path)

        vulns = imported_hosts(plugin)[0]["vulnerabilities"]
        assert [vuln["custom_fields"]["note"] for vuln in vulns] == [TOO_COMPLEX_LITERAL]
