"""
Test cases for CSV plugins fed malformed CSV: the import must fail instead of keeping the rows before the error.
"""

import csv
import io
import json
from pathlib import Path

import pytest

from faraday_plugins.plugins.repo.appscan_csv.plugin import Appscan_CSV_Plugin
from faraday_plugins.plugins.repo.cobalt.plugin import CobaltPlugin
from faraday_plugins.plugins.repo.faraday_csv.plugin import FaradayCSVPlugin, MalformedCSVError
from faraday_plugins.plugins.repo.faradayasset_csv.plugin import AssetCSVPlugin
from faraday_plugins.plugins.repo.faradaycredential_csv.plugin import CredentialCSVPlugin
from faraday_plugins.plugins.repo.google_scc_csv.plugin import GoogleSCCCSV
from faraday_plugins.plugins.repo.ip360.plugin import Ip360Plugin
from faraday_plugins.plugins.repo.nessus_sc.plugin import NessusScPlugin
from faraday_plugins.plugins.repo.orca_csv.plugin import OrcaCSV
from faraday_plugins.plugins.repo.owasp.plugin import owaspDependencyCheckPlugin
from faraday_plugins.plugins.repo.prowler.plugin import ProwlerPlugin
from faraday_plugins.plugins.repo.saint.plugin import SaintPlugin
from faraday_plugins.plugins.repo.securityscorecard_csv.plugin import SecScoreCard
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


def asset_csv_input(header="asset,description,os,mac_address\n", broken_middle=False):
    rows = [f"10.0.0.{index},Server {index},Linux,00:00:00:00:00:0{index}\n" for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


COBALT_HEADER = (
    "Token,Tag,Title,Type,Description,StepsToReproduce,SuggestedFix,BrowserUrl,HttpRequest,"
    "RefKey,ResearcherUrl,ReportUrl,CreatedAt\n"
)


def cobalt_input(header=COBALT_HEADER, broken_middle=False):
    # IP addresses, so that resolving the hostname doesn't need DNS.
    rows = [f"tok{index},TAG-{index},Finding {index},XSS,Desc,Steps,Fix,https://10.0.0.{index}/path,,"
            f"REF-{index},,https://cobalt.example.com/{index},2024-01-0{index + 1}\n" for index in range(ROWS)]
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


def orca_csv_input(header=None, broken_middle=False):
    return fixture_input(DATA / "orca" / "orca_discovery_export.csv", "Name", header, broken_middle)


def saint_input(header=None, broken_middle=False):
    return fixture_input(DATA / "saint" / "saint_ok.csv", "Tutorial", header, broken_middle)


def securityscorecard_input(header=None, broken_middle=False):
    return fixture_input(DATA / "securityscorecard" / "securityscorecard_issues.csv", "ISSUE TYPE TITLE",
                         header, broken_middle)


OWASP_HEADER = ("Project,ScanDate,DependencyName,DependencyPath,Description,CVE,CWE,CVSSv3_BaseSeverity,"
                "CVSSv3,CVSSv2,Vulnerability\n")


def owasp_input(header=OWASP_HEADER, broken_middle=False):
    rows = [f"project{index},2024-01-01,lib{index},/lib{index}.jar,Desc,CVE-2021-000{index},,HIGH,,,Vuln {index}\n"
            for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


NESSUS_SC_HEADER = ("Plugin Name,Severity,IP Address,DNS Name,Protocol,Port,Description,Solution,"
                    "CVSS V3 Vector,CVSS V2 Vector,See Also,Cross References,CVE\n")


def nessus_sc_input(header=NESSUS_SC_HEADER, broken_middle=False):
    rows = [f"Plugin {index},High,10.0.0.{index},host{index},TCP,80,Desc,Fix,,,,,\n" for index in range(ROWS)]
    return report_lines(header, rows, broken_middle)


def prowler_csv_input(header="CHECK_ID;STATUS;SEVERITY;PROVIDER;CHECK_TITLE;RESOURCE_UID\n", broken_middle=False):
    rows = [f"check_{index};FAIL;high;aws;Check {index};arn:aws:s3:::bucket{index}\n" for index in range(ROWS)]
    return report_lines(header, rows, broken_middle, delimiter=";")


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
    pytest.param(AssetCSVPlugin, asset_csv_input, parse_text, "asset,descr\ription,os,mac_address\n",
                 id="faradayasset_csv"),
    pytest.param(CobaltPlugin, cobalt_input, parse_text, "Token,Ta\rg,Title\n", id="cobalt"),
    pytest.param(OrcaCSV, orca_csv_input, parse_text, "Name,Cve\rId,CvssSeverity\n", id="orca_csv"),
    pytest.param(SaintPlugin, saint_input, parse_text, "IP Address,Host\rname\n", id="saint"),
    pytest.param(owaspDependencyCheckPlugin, owasp_input, parse_text, "Project,Scan\rDate\n", id="owasp"),
    pytest.param(NessusScPlugin, nessus_sc_input, parse_text, "IP Address,DNS\r Name\n", id="nessus_sc"),
    pytest.param(ProwlerPlugin, prowler_csv_input, parse_text, "CHECK_ID;STA\rTUS;SEVERITY\n", id="prowler_csv"),
    pytest.param(SecScoreCard, securityscorecard_input, parse_text, "LABEL,PROV\rIDER,HOSTNAME\n",
                 id="securityscorecard_csv"),
]


@pytest.fixture
def default_csv_field_limit():
    """Other plugins raise the process-wide limit while they parse; start from csv's default and restore it."""
    previous = csv.field_size_limit(CSV_DEFAULT_FIELD_LIMIT)
    yield
    csv.field_size_limit(previous)


def imported_vulns(plugin):
    """The vulnerabilities the plugin imported; the credentials of faradaycredential_csv, the hosts of faradayasset_csv."""
    data = json.loads(plugin.get_json())
    if isinstance(plugin, AssetCSVPlugin):
        return data["hosts"]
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
    @pytest.mark.parametrize("plugin_class, build_input", [
        pytest.param(OrcaCSV, orca_csv_input, id="orca_csv"),
        pytest.param(TenableIOCSVExport, tenableio_input, id="tenableio_csv"),
        pytest.param(GoogleSCCCSV, google_scc_input, id="google_scc_csv"),
        pytest.param(SaintPlugin, saint_input, id="saint"),
    ])
    def test_invalid_utf8_in_a_row_fails_the_whole_import(self, tmp_path, plugin_class, build_input):
        # These plugins get the whole text: PluginBase decodes the file before parsing, so nothing is imported.
        lines = build_input().encode().split(b"\n")
        lines[2] = b"\xff\xfe" + lines[2]
        path = tmp_path / "report.csv"
        path.write_bytes(b"\n".join(lines))
        plugin = plugin_class()

        with pytest.raises(UnicodeDecodeError, match="'utf-8' codec can't decode byte 0xff"):
            plugin.processReport(path)

        assert imported_vulns(plugin) == []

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


class TestAssetCSVThroughProcessReport:
    def test_long_value_doesnt_hide_the_header(self, tmp_path):
        # csv.Sniffer couldn't determine the delimiter of this file and nothing was imported.
        path = tmp_path / "assets.csv"
        long_description = "d" * 3000
        path.write_text(f"asset,description,os,mac_address\n10.0.0.1,{long_description},Linux,\n10.0.0.2,Db,Linux,\n")
        plugin = AssetCSVPlugin()

        plugin.processReport(path)

        hosts = imported_vulns(plugin)
        assert [(host["ip"], host["description"]) for host in hosts] == [
            ("10.0.0.1", long_description), ("10.0.0.2", "Db")]

    def test_field_over_the_csv_limit_fails_the_import(self, tmp_path, default_csv_field_limit):
        path = tmp_path / "assets.csv"
        path.write_text("asset,description,os,mac_address\n10.0.0.1,Web,Linux,\n"
                        f"10.0.0.2,{'d' * (CSV_DEFAULT_FIELD_LIMIT + 1)},Linux,\n10.0.0.3,Db,Linux,\n")
        plugin = AssetCSVPlugin()

        with pytest.raises(MalformedCSVError, match="after line 2: field larger than field limit"):
            plugin.processReport(path)

    @pytest.mark.parametrize("delimiter", [",", ";", "\t", "|"])
    def test_delimiter_comes_from_the_header(self, tmp_path, delimiter):
        path = tmp_path / "assets.csv"
        lines = [["asset", "description", "os", "mac_address"], ["10.0.0.1", "Web", "Linux", "aa:bb"]]
        path.write_text("".join(delimiter.join(line) + "\n" for line in lines))
        plugin = AssetCSVPlugin()

        plugin.processReport(path)

        assert [(host["ip"], host["os"], host["mac"]) for host in imported_vulns(plugin)] == [
            ("10.0.0.1", "Linux", "aa:bb")]

    def test_rows_without_asset_are_skipped(self, tmp_path, caplog):
        path = tmp_path / "assets.csv"
        path.write_text("asset,description,os,mac_address\n,Orphan,Linux,\n10.0.0.1\n10.0.0.2,Db,Linux,\n")
        plugin = AssetCSVPlugin()

        plugin.processReport(path)

        assert [host["ip"] for host in imported_vulns(plugin)] == ["10.0.0.1", "10.0.0.2"]
        assert "Row without asset skipped (CSV line 2)" in caplog.text

    def test_missing_required_column_imports_nothing(self, tmp_path, caplog):
        path = tmp_path / "assets.csv"
        path.write_text("asset,description\n10.0.0.1,Web\n")
        plugin = AssetCSVPlugin()

        plugin.processReport(path)

        assert imported_vulns(plugin) == []
        assert "Missing required headers" in caplog.text


class TestCobaltThroughProcessReport:
    def test_field_over_the_csv_limit_fails_the_import(self, tmp_path, default_csv_field_limit):
        lines = cobalt_input().splitlines(keepends=True)
        lines[2] = lines[2].replace(",Steps,", f",{'s' * (CSV_DEFAULT_FIELD_LIMIT + 1)},")
        report = "".join(lines)
        path = tmp_path / "cobalt.csv"
        path.write_text(report)
        plugin = CobaltPlugin()

        with pytest.raises(MalformedCSVError, match="after line 2: field larger than field limit"):
            plugin.processReport(path)

    def test_short_row_with_url_imports(self, tmp_path):
        # Ends after BrowserUrl: HttpRequest, RefKey, ResearcherUrl, ReportUrl and CreatedAt are missing.
        path = tmp_path / "cobalt.csv"
        path.write_text(cobalt_input() + "tok9,TAG-9,Short,XSS,Desc,Steps,Fix,https://10.0.0.9/short\n")
        plugin = CobaltPlugin()

        plugin.processReport(path)

        vulns = imported_vulns(plugin)
        assert len(vulns) == ROWS + 1
        short = next(vuln for vuln in vulns if vuln["name"] == "Short")
        assert short["refs"] == []
        assert short["request"] == "https://10.0.0.9/short"

    def test_short_row_without_url_is_skipped(self, tmp_path):
        path = tmp_path / "cobalt.csv"
        path.write_text(cobalt_input() + "tok9,TAG-9\n")
        plugin = CobaltPlugin()

        plugin.processReport(path)

        assert len(imported_vulns(plugin)) == ROWS

    def test_row_with_extra_fields_imports(self, tmp_path):
        path = tmp_path / "cobalt.csv"
        path.write_text(cobalt_input().rstrip("\n") + ",extra,'quoted\n")
        plugin = CobaltPlugin()

        plugin.processReport(path)

        assert len(imported_vulns(plugin)) == ROWS


class TestSecurityScorecardShortRows:
    def test_missing_trailing_columns_are_empty_not_none(self, tmp_path):
        header = "ISSUE ID,ISSUE TYPE TITLE,ISSUE TYPE SEVERITY,ISSUE RECOMMENDATION,DESCRIPTION,HOSTNAME,IP ADDRESSES,DATA\n"
        path = tmp_path / "issues.csv"
        path.write_text(header + "1001,Weak TLS,MEDIUM,Fix,Desc,host.example.com,10.0.0.1\n")
        plugin = SecScoreCard()

        plugin.processReport(path)

        [vuln] = imported_vulns(plugin)
        assert vuln["data"] == ""
        assert vuln["name"] == "Weak TLS"
