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
from faraday_plugins.plugins.repo.faradaycredential_csv.plugin import CredentialCSVPlugin
from faraday_plugins.plugins.repo.google_scc_csv.plugin import GoogleSCCCSV
from faraday_plugins.plugins.repo.ip360.plugin import Ip360Plugin
from faraday_plugins.plugins.repo.tenableio_csv.plugin import TenableIOCSVExport

DATA = Path.cwd() / "tests" / "data"

# An unquoted carriage return inside a field: csv raises "new-line character seen in unquoted field"
# when the text isn't read with universal newlines (parseOutputString callers pass it as is).
BROKEN_FIELD = "broken\rfield"
ROWS = 3
# csv's default field size limit: plugins that don't raise it fail on a longer field.
CSV_DEFAULT_FIELD_LIMIT = 131072

FARADAY_CSV_HEADER = "ip,hostnames,cf_note,name,desc,severity\n"
APPSCAN_PREAMBLE = "HCL AppScan on Cloud\n" + "\n" * 14
APPSCAN_HEADER = (
    "Issue Id,Severity,Issue Type Name,Remediation,Threat Class,Security Risk,Cause,Cwe,Cve,Location,"
    "Date Created,Line,Calling Method,Source File,Resolution,Description\n"
)
IP360_HEADER = (
    "IP,OS,NetBIOS Name,NetBIOS Domain,Port,Vulnerability,Description,Remediation,CVE,"
    "Vulnerability ID,Risk,Skill,CVSS V2,CVSS V3\n"
)


def report_lines(header, rows, broken_middle, delimiter=","):
    """The header and the rows; with broken_middle, the middle row starts with an unquoted carriage return."""
    lines = [header] + rows
    if broken_middle:
        lines[2] = BROKEN_FIELD + delimiter + lines[2]
    return "".join(lines)


def faraday_csv_input(header=FARADAY_CSV_HEADER, broken_middle=False):
    rows = [f"10.0.0.{index},,,Vuln {index},Description,high\n" for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


def appscan_input(header=APPSCAN_HEADER, broken_middle=False):
    rows = [f"id-{index},High,Issue {index},Fix it,Class,Risk,Cause,79,,/app/file.py,,1,main,,,Desc\n"
            for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


def ip360_input(header=IP360_HEADER, broken_middle=False):
    rows = [f"10.0.0.{index},Linux,host,domain,80/tcp,Vuln {index},Desc,Fix it,CVE-2021-1234,{index},High,Low,5.0,6.0\n"
            for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


def credential_csv_input(header="username,password,endpoint\n", broken_middle=False):
    rows = [f"user{index},pass{index},https://site{index}.example.com\n" for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


def fixture_input(path, name_column, header=None, broken_middle=False):
    """The fixture's header and ROWS copies of its first finding, each with its own name."""
    text = path.read_text(encoding="utf-8-sig")
    delimiter = max((",", ";"), key=text.splitlines()[0].count)
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    # Some exports (Google SCC) separate findings with empty rows.
    finding = next(row for row in reader if any(row.values()))
    rows = []
    for index in range(ROWS):
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=reader.fieldnames, delimiter=delimiter, lineterminator="\n")
        writer.writerow({**finding, name_column: f"{finding[name_column]} {index}"})
        rows.append(output.getvalue())
    if header is None:
        header = delimiter.join(reader.fieldnames) + "\n"
    return report_lines(header, rows, broken_middle, delimiter)


def tenableio_input(header=None, broken_middle=False):
    return fixture_input(DATA / "tenableio" / "tenableio_csv_export.csv", "Name", header, broken_middle)


def google_scc_input(header=None, broken_middle=False):
    return fixture_input(DATA / "google_scc" / "google_scc_export.csv", "finding.category", header, broken_middle)


def parse_text(plugin, report):
    plugin.parseOutputString(report)


def parse_stream(plugin, report):
    # faraday_csv and appscan_csv read the opened file line by line (appscan_csv after its 15 preamble lines).
    plugin.parseOutputString(io.StringIO(report))


def parse_bytes(plugin, report):
    plugin.parseOutputString(report.encode())


PLUGINS = [
    pytest.param(FaradayCSVPlugin, faraday_csv_input, parse_stream, "ip,na\rme,desc\n", id="faraday_csv"),
    pytest.param(Appscan_CSV_Plugin, appscan_input, parse_stream, "Issue Id,Issue Type\r Name\n", id="appscan_csv"),
    pytest.param(Ip360Plugin, ip360_input, parse_bytes, "IP,Vulner\rability,Port\n", id="ip360"),
    pytest.param(TenableIOCSVExport, tenableio_input, parse_text, "IP Address,Na\rme\n", id="tenableio_csv"),
    pytest.param(GoogleSCCCSV, google_scc_input, parse_text, "finding.name;finding.cate\rgory\n",
                 id="google_scc_csv"),
    pytest.param(CredentialCSVPlugin, credential_csv_input, parse_text, "username,password,end\rpoint\n",
                 id="faradaycredential_csv"),
]


@pytest.fixture
def default_csv_field_limit():
    """Other plugins raise the process-wide limit while they parse; start from csv's default and restore it."""
    previous = csv.field_size_limit(CSV_DEFAULT_FIELD_LIMIT)
    yield
    csv.field_size_limit(previous)


def imported_vulns(plugin):
    """The vulnerabilities, or the credentials of faradaycredential_csv, the plugin imported."""
    data = json.loads(plugin.get_json())
    vulns = list(data.get("credentials", []))
    for host in data["hosts"]:
        vulns.extend(host["vulnerabilities"])
        for service in host["services"]:
            vulns.extend(service["vulnerabilities"])
    return vulns


@pytest.mark.parametrize("plugin_class, build_input, parse, malformed_header", PLUGINS)
class TestMalformedCSV:
    def test_valid_report_imports_every_row(self, plugin_class, build_input, parse, malformed_header):
        plugin = plugin_class()

        parse(plugin, build_input())

        assert len(imported_vulns(plugin)) == ROWS

    def test_malformed_row_fails_the_import_with_its_line(self, plugin_class, build_input, parse, malformed_header):
        report = build_input(broken_middle=True)
        lines_before_error = report.split(BROKEN_FIELD)[0].count("\n")
        plugin = plugin_class()

        with pytest.raises(MalformedCSVError,
                           match=f"after line {lines_before_error}: new-line character seen in unquoted field"):
            parse(plugin, report)

    def test_malformed_header_fails_the_import(self, plugin_class, build_input, parse, malformed_header):
        plugin = plugin_class()

        with pytest.raises(MalformedCSVError, match="new-line character seen in unquoted field"):
            parse(plugin, build_input(header=malformed_header))

        assert imported_vulns(plugin) == []

    def test_error_is_a_csv_error_for_callers_that_catch_it(self, plugin_class, build_input, parse, malformed_header):
        plugin = plugin_class()

        with pytest.raises(csv.Error):
            parse(plugin, build_input(broken_middle=True))


class TestMalformedCSVThroughProcessReport:
    @pytest.mark.parametrize("plugin_class, report", [
        pytest.param(FaradayCSVPlugin, faraday_csv_input(), id="faraday_csv"),
        pytest.param(Appscan_CSV_Plugin, APPSCAN_PREAMBLE + appscan_input(), id="appscan_csv"),
    ])
    def test_report_with_invalid_utf8_fails_the_import(self, tmp_path, plugin_class, report):
        path = tmp_path / "report.csv"
        path.write_bytes(report.encode() + b"10.0.0.9,\xff\xfe,,Vuln,Description,high\n")
        plugin = plugin_class()

        with pytest.raises(MalformedCSVError, match="'utf-8' codec can't decode"):
            plugin.processReport(path)

    @pytest.mark.parametrize("plugin_class, report", [
        pytest.param(FaradayCSVPlugin, faraday_csv_input(), id="faraday_csv"),
        pytest.param(Appscan_CSV_Plugin, APPSCAN_PREAMBLE + appscan_input(), id="appscan_csv"),
    ])
    def test_valid_report_imports_every_row(self, tmp_path, plugin_class, report):
        path = tmp_path / "report.csv"
        path.write_text(report)
        plugin = plugin_class()

        plugin.processReport(path)

        assert len(imported_vulns(plugin)) == ROWS


class TestCredentialCSVThroughProcessReport:
    def test_field_over_the_csv_limit_fails_the_import(self, tmp_path, default_csv_field_limit):
        path = tmp_path / "credentials.csv"
        rows = [["user0", "pass0", "site0"], ["user1", "pass1", "x" * (CSV_DEFAULT_FIELD_LIMIT + 1)],
                ["user2", "pass2", "site2"]]
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["username", "password", "endpoint"])
            writer.writerows(rows)
        plugin = CredentialCSVPlugin()

        with pytest.raises(MalformedCSVError, match="after line 2: field larger than field limit"):
            plugin.processReport(path)

    def test_long_value_doesnt_change_the_delimiter(self, tmp_path):
        # csv.Sniffer took "u" as the delimiter of this file and nothing was imported.
        path = tmp_path / "credentials.csv"
        long_password = "p" * 3000
        path.write_text(f"username,password,endpoint\nuser0,{long_password},site0\nuser1,pass1,site1\n")
        plugin = CredentialCSVPlugin()

        plugin.processReport(path)

        assert [(cred["username"], cred["password"]) for cred in imported_vulns(plugin)] == [
            ("user0", long_password), ("user1", "pass1")]

    @pytest.mark.parametrize("header, row", [
        pytest.param("user;pass\n", "alice;secret\n", id="semicolon"),
        pytest.param("login\tpassword\tsite\n", "alice\tsecret\thttps://site\n", id="tab"),
        pytest.param("email|clave\n", "alice|secret\n", id="pipe"),
    ])
    def test_delimiter_comes_from_the_header(self, tmp_path, header, row):
        path = tmp_path / "credentials.csv"
        path.write_text(header + row)
        plugin = CredentialCSVPlugin()

        plugin.processReport(path)

        assert [(cred["username"], cred["password"]) for cred in imported_vulns(plugin)] == [("alice", "secret")]
