import csv
import io
import json
import sys

import pytest

from faraday_plugins.plugins.manager import PluginsManager
from faraday_plugins.plugins.repo.ip360.plugin import Ip360Parser, build_refs, parse_port

COLUMNS = [
    "IP", "OS", "NetBIOS Name", "NetBIOS Domain", "Port", "Vulnerability",
    "Description", "Remediation", "CVE", "Vulnerability ID", "Risk", "Skill",
    "CVSS V2", "CVSS V3",
]


def _csv(*ports, cvss_v2="5.0"):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS)
    writer.writeheader()
    for index, port in enumerate(ports):
        writer.writerow({
            "IP": f"10.0.0.{index + 1}", "OS": "Linux", "NetBIOS Name": "host",
            "NetBIOS Domain": "WORKGROUP", "Port": port, "Vulnerability": f"Vuln {index}",
            "Description": "desc", "Remediation": "fix", "CVE": "CVE-2020-0001",
            "Vulnerability ID": "1", "Risk": "2", "Skill": "3",
            "CVSS V2": cvss_v2, "CVSS V3": "5.0",
        })
    return buffer.getvalue().encode()


def _services(*ports):
    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(_csv(*ports))
    report = json.loads(plugin.get_json())
    return [
        (service["port"], service["protocol"])
        for host in sorted(report["hosts"], key=lambda h: h["ip"])
        for service in host["services"]
    ]


@pytest.mark.parametrize("port_value, expected", [
    ("80/tcp", ("80", "tcp")),
    (" 443 / tcp ", ("443", "tcp")),
    ("8080", ("8080", "unknown")),
    ("22/", ("22", "unknown")),
    ("-", ("0", "unknown")),
    ("", ("0", "unknown")),
    (None, ("0", "unknown")),
    ("abc/tcp", ("0", "unknown")),
    ("abc", ("0", "unknown")),
    ("/tcp", ("0", "unknown")),
    ("-1/tcp", ("0", "unknown")),
    ("8.0/tcp", ("0", "unknown")),
    ("²/tcp", ("0", "unknown")),
    ("0/tcp", ("0", "tcp")),
    ("65535/udp", ("65535", "udp")),
    ("00080/tcp", ("00080", "tcp")),
    ("65536/tcp", ("0", "unknown")),
    ("000080/tcp", ("0", "unknown")),
    ("9" * 5000 + "/tcp", ("0", "unknown")),
])
def test_parse_port_splits_valid_cells_and_falls_back_on_malformed(port_value, expected):
    assert parse_port(port_value) == expected


def test_malformed_port_cells_import_as_port_zero():
    services = _services("abc/tcp", "abc", "-", "", "9" * 5000 + "/tcp", "65536/tcp", "22/tcp", "8080")

    assert services == [
        (0, "unknown"),
        (0, "unknown"),
        (0, "unknown"),
        (0, "unknown"),
        (0, "unknown"),
        (0, "unknown"),
        (22, "tcp"),
        (8080, "unknown"),
    ]


def test_field_longer_than_csv_default_limit_imports_and_restores_limit():
    description = "A" * 200_000
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS)
    writer.writeheader()
    writer.writerow({
        "IP": "10.0.0.1", "Port": "80/tcp", "Vulnerability": "Long vuln",
        "Description": description, "CVSS V2": "5.0",
    })
    previous_limit = csv.field_size_limit()

    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(buffer.getvalue().encode())
    [host] = json.loads(plugin.get_json())["hosts"]

    assert [v["desc"] for v in host["services"][0]["vulnerabilities"]] == [description]
    assert csv.field_size_limit() == previous_limit


def test_csv_limit_is_restored_when_reading_fails(monkeypatch):
    parser = Ip360Parser(_csv("80/tcp"))
    previous_limit = csv.field_size_limit()

    def broken_rows():
        assert csv.field_size_limit() == sys.maxsize
        raise csv.Error("broken row")
        yield

    monkeypatch.setattr(parser, "csv_reader", broken_rows())

    with pytest.raises(csv.Error):
        parser.parse()
    assert csv.field_size_limit() == previous_limit


def test_report_without_port_column_imports_services_as_port_zero():
    lines = _csv("80/tcp").decode().splitlines()
    kept = [index for index, column in enumerate(lines[0].split(",")) if column != "Port"]
    report = "\n".join(",".join(line.split(",")[i] for i in kept) for line in lines)

    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(report.encode())
    [host] = json.loads(plugin.get_json())["hosts"]

    assert [(s["port"], s["protocol"]) for s in host["services"]] == [(0, "unknown")]
    assert len(host["services"][0]["vulnerabilities"]) == 1


@pytest.mark.parametrize("cvss_v2, severity", [
    ("N/A", "info"),
    ("", "info"),
    ("2.1", "low"),
    ("5.0", "med"),
    ("9.8", "high"),
    ("10", "high"),
    ("11", "info"),
    ("-1", "info"),
])
def test_cvss_v2_maps_to_severity(cvss_v2, severity):
    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(_csv("80/tcp", cvss_v2=cvss_v2))
    [host] = json.loads(plugin.get_json())["hosts"]

    assert [v["severity"] for v in host["services"][0]["vulnerabilities"]] == [severity]


def _vulns(report_bytes):
    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(report_bytes)
    report = json.loads(plugin.get_json())
    return {
        host["ip"]: [
            (vuln["severity"], sorted(ref["name"] for ref in vuln["refs"]))
            for service in host["services"]
            for vuln in service["vulnerabilities"]
        ]
        for host in report["hosts"]
    }


def test_build_refs_labels_every_present_column():
    row = {
        "CVE": "CVE-2020-0001", "Vulnerability ID": "1", "Risk": "2", "Skill": "3",
        "CVSS V2": "5.0", "CVSS V3": "6.1",
    }

    assert build_refs(row) == [
        "CVE-2020-0001", "Vuln ID: 1", "Risk: 2", "Skill: 3", "CVSS V2: 5.0", "CVSS V3: 6.1",
    ]


def test_build_refs_skips_missing_none_and_blank_cells():
    row = {"CVE": " ", "Vulnerability ID": None, "Risk": "", "Skill": "\t3 ", "CVSS V3": "6.1"}

    assert build_refs(row) == ["Skill: 3", "CVSS V3: 6.1"]


FULL_REFS = {
    "CVE": "CVE-2020-0001", "Vulnerability ID": "Vuln ID: 1", "Risk": "Risk: 2",
    "Skill": "Skill: 3", "CVSS V2": "CVSS V2: 5.0", "CVSS V3": "CVSS V3: 5.0",
}


@pytest.mark.parametrize("missing_column, severity", [
    ("CVSS V2", "info"),
    ("CVSS V3", "med"),
    ("Skill", "med"),
    ("Risk", "med"),
    ("Vulnerability ID", "med"),
    ("CVE", "med"),
])
def test_report_without_a_ref_column_imports_the_vuln(missing_column, severity):
    lines = _csv("80/tcp").decode().splitlines()
    kept = [index for index, column in enumerate(lines[0].split(",")) if column != missing_column]
    report = "\n".join(",".join(line.split(",")[i] for i in kept) for line in lines)

    expected_refs = sorted(ref for column, ref in FULL_REFS.items() if column != missing_column)
    assert _vulns(report.encode()) == {"10.0.0.1": [(severity, expected_refs)]}


def test_row_shorter_than_header_imports_with_available_refs():
    report = (
        ",".join(COLUMNS) + "\n"
        "10.0.0.1,Linux,host,WORKGROUP,80/tcp,Vuln,desc,fix,CVE-2020-0001,7\n"
    ).encode()

    assert _vulns(report) == {"10.0.0.1": [("info", ["CVE-2020-0001", "Vuln ID: 7"])]}


def _vuln_names(report_bytes):
    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(report_bytes)
    report = json.loads(plugin.get_json())
    return {
        host["ip"]: [vuln["name"] for service in host["services"] for vuln in service["vulnerabilities"]]
        for host in report["hosts"]
    }


def test_rows_without_vulnerability_name_are_skipped():
    report = (
        ",".join(COLUMNS) + "\n"
        "10.0.0.1,Linux,host,WORKGROUP,80/tcp, Kept vuln \t,desc,fix,CVE-2020-0001,1,2,3,5.0,5.0\n"
        "10.0.0.2,Linux,host,WORKGROUP,80/tcp,,desc,fix,CVE-2020-0001,1,2,3,5.0,5.0\n"
        "10.0.0.3,Linux,host,WORKGROUP,80/tcp,  \t ,desc,fix,CVE-2020-0001,1,2,3,5.0,5.0\n"
        "10.0.0.4,Linux,host,WORKGROUP,22/tcp\n"
    ).encode()

    assert _vuln_names(report) == {"10.0.0.1": ["Kept vuln"]}


def _without_column(report_bytes, dropped):
    lines = report_bytes.decode().splitlines()
    kept = [index for index, column in enumerate(lines[0].split(",")) if column != dropped]
    return "\n".join(",".join(line.split(",")[i] for i in kept) for line in lines).encode()


def _emitted(report_bytes):
    plugin = PluginsManager().get_plugin("Ip360")
    plugin.parseOutputString(report_bytes)
    return json.loads(plugin.get_json())["hosts"]


@pytest.mark.parametrize("dropped", COLUMNS)
def test_missing_column_never_emits_null_required_fields(dropped):
    hosts = _emitted(_without_column(_csv("80/tcp", "22/tcp"), dropped))

    if dropped in ("IP", "Vulnerability"):
        assert hosts == []
        return
    assert len(hosts) == 2
    for host in hosts:
        assert isinstance(host["ip"], str) and host["ip"]
        for service in host["services"]:
            for vuln in service["vulnerabilities"]:
                assert isinstance(vuln["name"], str) and vuln["name"]
                assert isinstance(vuln["desc"], str)
                assert isinstance(vuln["resolution"], str)


def test_row_cut_after_vulnerability_name_imports_with_empty_description():
    report = (",".join(COLUMNS) + "\n10.0.0.1,Linux,host,WORKGROUP,80/tcp,Cut vuln\n").encode()

    [host] = _emitted(report)
    [vuln] = host["services"][0]["vulnerabilities"]

    assert (vuln["name"], vuln["desc"], vuln["resolution"]) == ("Cut vuln", "", "")


def test_rows_without_ip_are_skipped():
    report = (
        ",".join(COLUMNS) + "\n"
        " 10.0.0.1 ,Linux,host,WORKGROUP,80/tcp,Kept,desc,fix,,,,,5.0,\n"
        ",Linux,host,WORKGROUP,80/tcp,No ip,desc,fix,,,,,5.0,\n"
        " \t ,Linux,host,WORKGROUP,80/tcp,Blank ip,desc,fix,,,,,5.0,\n"
    ).encode()

    assert _vuln_names(report) == {"10.0.0.1": ["Kept"]}


def test_report_without_vulnerability_column_imports_nothing():
    lines = _csv("80/tcp", "22/tcp").decode().splitlines()
    kept = [index for index, column in enumerate(lines[0].split(",")) if column != "Vulnerability"]
    report = "\n".join(",".join(line.split(",")[i] for i in kept) for line in lines)

    assert _vuln_names(report.encode()) == {}


def _process_report_file(tmp_path, content: bytes):
    """Run a report file through processReport, the server and faraday-cli entry point."""
    report_path = tmp_path / "ip360.csv"
    report_path.write_bytes(content)
    plugin = PluginsManager().get_plugin("Ip360")
    plugin.processReport(report_path)
    return json.loads(plugin.get_json())["hosts"]


def _host_summary(hosts):
    return [
        (host["ip"], service["port"], service["protocol"], vuln["name"], vuln["desc"], vuln["severity"])
        for host in hosts
        for service in host["services"]
        for vuln in service["vulnerabilities"]
    ]


@pytest.mark.parametrize("prefix", [b"", b"\xef\xbb\xbf"], ids=["plain", "utf8_bom"])
def test_process_report_imports_report_file(tmp_path, prefix):
    hosts = _process_report_file(tmp_path, prefix + _csv("80/tcp", "abc/tcp"))

    assert _host_summary(hosts) == [
        ("10.0.0.1", 80, "tcp", "Vuln 0", "desc", "med"),
        ("10.0.0.2", 0, "unknown", "Vuln 1", "desc", "med"),
    ]


def test_process_report_keeps_non_ascii_text(tmp_path):
    report = (
        ",".join(COLUMNS) + "\n"
        "10.0.0.1,Linux,host,WORKGROUP,443/tcp,Certificado inválido,Descripción con ñ,fix,,,,,N/A,\n"
    ).encode("utf-8")

    hosts = _process_report_file(tmp_path, report)

    assert _host_summary(hosts) == [
        ("10.0.0.1", 443, "tcp", "Certificado inválido", "Descripción con ñ", "info"),
    ]


@pytest.mark.parametrize("content", [
    "IP,Port,Vulnerability\n10.0.0.1,80/tcp,V\n",
    "﻿IP,Port,Vulnerability\n10.0.0.1,80/tcp,V\n",
    b"\xef\xbb\xbfIP,Port,Vulnerability\n10.0.0.1,80/tcp,V\n",
    b"IP,Port,Vulnerability\n10.0.0.1,80/tcp,V\xff\n",
], ids=["text", "text_bom", "bytes_bom", "bytes_invalid_utf8"])
def test_parser_accepts_text_and_bytes(content):
    [(host, _, service, vulnerability)] = Ip360Parser(content).parse()

    assert host["name"] == "10.0.0.1"
    assert service["port"] == "80/tcp"
    assert vulnerability["name"].startswith("V")
