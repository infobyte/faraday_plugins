import csv
import io
import json

import pytest

from faraday_plugins.plugins.manager import PluginsManager
from faraday_plugins.plugins.repo.ip360.plugin import parse_port

COLUMNS = [
    "IP", "OS", "NetBIOS Name", "NetBIOS Domain", "Port", "Vulnerability",
    "Description", "Remediation", "CVE", "Vulnerability ID", "Risk", "Skill",
    "CVSS V2", "CVSS V3",
]


def _csv(*ports):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS)
    writer.writeheader()
    for index, port in enumerate(ports):
        writer.writerow({
            "IP": f"10.0.0.{index + 1}", "OS": "Linux", "NetBIOS Name": "host",
            "NetBIOS Domain": "WORKGROUP", "Port": port, "Vulnerability": f"Vuln {index}",
            "Description": "desc", "Remediation": "fix", "CVE": "CVE-2020-0001",
            "Vulnerability ID": "1", "Risk": "2", "Skill": "3",
            "CVSS V2": "5.0", "CVSS V3": "5.0",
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
])
def test_parse_port_splits_valid_cells_and_falls_back_on_malformed(port_value, expected):
    assert parse_port(port_value) == expected


def test_malformed_port_cells_import_as_port_zero():
    services = _services("abc/tcp", "abc", "-", "22/tcp", "8080")

    assert services == [
        (0, "unknown"),
        (0, "unknown"),
        (0, "unknown"),
        (22, "tcp"),
        (8080, "unknown"),
    ]
