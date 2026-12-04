"""
Faraday Penetration Test IDE
Copyright (C) 2018  Infobyte LLC (http://www.infobytesec.com/)
See the file 'doc/LICENSE' for the license information
"""
import csv
import sys
from io import StringIO
from faraday_plugins.plugins.plugin import PluginBase
from faraday_plugins.plugins.repo.faraday_csv.plugin import iter_csv_rows

MAX_PORT = 65535
MAX_PORT_DIGITS = len(str(MAX_PORT))

def calculate_severity(number):
    if number is None:
        return "info"
    try:
        number = float(number)
    except (TypeError, ValueError):
        return "info"
    # Based in CVSS V2
    if 0 <= number < 4.0:
        return "low"
    elif 4.0 <= number < 7.0:
        return "med"
    elif 7.0 <= number <= 10:
        return "high"


def parse_port(port_value):
    """Split an IP360 ``Port`` cell (``80/tcp``, ``80``, ``-``) into (port, protocol).

    Anything whose port part is not a decimal number in the TCP/UDP range
    falls back to port 0 with an unknown protocol, so a malformed cell never
    aborts the import. The length check comes first: ``int()`` refuses
    strings longer than 4300 digits even when ``isdecimal()`` accepts them.
    """
    port, _, protocol = (port_value or "").strip().partition("/")
    port = port.strip()
    protocol = protocol.strip()
    if not (port.isdecimal() and len(port) <= MAX_PORT_DIGITS and int(port) <= MAX_PORT):
        return "0", "unknown"
    return port, protocol or "unknown"


LABELED_REF_COLUMNS = (
    ("Vuln ID", "Vulnerability ID"),
    ("Risk", "Risk"),
    ("Skill", "Skill"),
    ("CVSS V2", "CVSS V2"),
    ("CVSS V3", "CVSS V3"),
)


def build_refs(row):
    """Build the reference list from a CSV row, skipping missing or empty cells.

    ``csv.DictReader`` yields None for columns absent from the header and for
    trailing cells of a row shorter than the header.
    """
    refs = []
    cve = (row.get("CVE") or "").strip()
    if cve:
        refs.append(cve)
    for label, column in LABELED_REF_COLUMNS:
        value = (row.get(column) or "").strip()
        if value:
            refs.append(f"{label}: {value}")
    return refs


class Ip360Parser:

    def __init__(self, csv_content):
        # processReport hands over text (PluginBase opens reports in text
        # mode); callers of parseOutputString may still pass bytes.
        if isinstance(csv_content, bytes):
            csv_content = csv_content.decode("utf-8", "replace")
        # A UTF-8 BOM would otherwise become part of the first header ("IP").
        self.csv_content = StringIO(csv_content.lstrip("\ufeff"))
        self.csv_reader = csv.DictReader(self.csv_content, delimiter=',', quotechar='"')

    def parse(self):
        # Long descriptions can exceed csv's default 128 KiB per field, which
        # raises csv.Error. The limit is process-wide, so restore it after reading.
        previous_limit = csv.field_size_limit(sys.maxsize)
        try:
            # Malformed rows raise MalformedCSVError with their line instead of a bare csv.Error.
            rows = list(iter_csv_rows(self.csv_reader))
        finally:
            csv.field_size_limit(previous_limit)

        result = []
        for row in rows:
            vuln_name = (row.get("Vulnerability") or "").strip()
            ip = (row.get("IP") or "").strip()
            if not vuln_name or not ip:
                # Rows without a vulnerability name or an IP (blank cell,
                # missing column or truncated row) cannot become a Faraday
                # vuln: the server rejects the whole report on a null host ip.
                continue

            host = {
                "name": ip,
                "os": row.get("OS")
            }

            interface = {
                "name": ip,
                "hostname_resolution": [row.get("NetBIOS Name")],
                "network_segment": row.get("NetBIOS Domain"),
            }

            service = {"port": row.get("Port")}

            vulnerability = {
                "name": vuln_name,
                # The server requires a non-null desc; missing cells become "".
                "description": row.get("Description") or "",
                "resolution": row.get("Remediation") or "",
                "ref": build_refs(row),
                "severity": row.get("CVSS V2")
            }

            result.append((host, interface, service, vulnerability))

        return result

class Ip360Plugin(PluginBase):
    """
    Example plugin to parse Ip360 output.
    """

    def __init__(self, *arg, **kwargs):
        super().__init__(*arg, **kwargs)
        self.id = "Ip360"
        self.name = "Ip360 CSV Output Plugin"
        self.plugin_version = "0.0.1"
        self.options = None

    def parseOutputString(self, output):

        parser = Ip360Parser(output)
        for host, interface, service, vulnerability in parser.parse():
            h_id = self.createAndAddHost(host.get("name"), host.get("os"), hostnames=interface.get("hostname_resolution"))
            port, protocol = parse_port(service.get("port"))

            s_id = self.createAndAddServiceToHost(
                h_id,
                service.get("port"),
                protocol=protocol,
                ports=[port])

            self.createAndAddVulnToService(
                h_id,
                s_id,
                vulnerability.get("name"),
                desc=vulnerability.get("description"),
                resolution=vulnerability.get("resolution"),
                severity=calculate_severity(vulnerability.get("severity")),
                ref=vulnerability.get("ref"))


def createPlugin(*args, **kwargs):
    return Ip360Plugin(*args, **kwargs)
