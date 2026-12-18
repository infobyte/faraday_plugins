"""
Faraday Penetration Test IDE
Copyright (C) 2013  Infobyte LLC (http://www.infobytesec.com/)
See the file 'doc/LICENSE' for the license information
"""

import io
from faraday_plugins.plugins.plugin import PluginCSVFormat
from faraday_plugins.plugins.plugins_utils import csv_field_size_limit
from faraday_plugins.plugins.repo.faraday_csv.plugin import iter_csv_rows
import csv


__author__ = "Erodriguez"
__copyright__ = "Copyright (c) 2019, Infobyte LLC"
__credits__ = ["Erodriguez"]
__license__ = ""
__version__ = "1.0.1"
__maintainer__ = "Erodriguez"
__email__ = "erodriguez@faradaysec.com"
__status__ = "Development"


class SecScoreCard(PluginCSVFormat):
    """
    Example plugin to parse SecScoreBoard_CSV output.
    """

    def __init__(self, *arg, **kwargs):
        super().__init__(*arg, **kwargs)
        self.csv_headers = [{"LABEL"}, {"PROVIDER"}]
        self.id = "SecScoreCard_CSV"
        self.name = "SecScoreCard_CSV Output Plugin"
        self.plugin_version = "0.0.1"
        self.version = "0.0.1"
        self.framework_version = "1.0.1"

    def parseOutputString(self, output):
        with csv_field_size_limit():
            return self._parse_output_string(output)

    def _parse_output_string(self, output):
        # Short rows read their missing columns as "" instead of None ("None" once passed through str()).
        reader = csv.DictReader(io.StringIO(output), delimiter=",", restval="")
        # Malformed rows raise MalformedCSVError with their line and fail the import.
        for row in iter_csv_rows(reader):
            path = row.get("IP ADDRESSES")
            if not path:
                path = row.get("FINAL URL")
            if not path:
                path = row.get("HOSTNAME", "")
            if not path:
                continue

            hostname = row.get("HOSTNAME", "")
            name = row.get("ISSUE TYPE TITLE", "")

            references = []
            cve = row.get("CVE", "")
            if cve:
                references.append(cve)

            desc = row.get("DESCRIPTION", "")

            h_id = self.createAndAddHost(
                name=path,
                hostnames=hostname,
            )
            self.createAndAddVulnToHost(
                host_id=h_id,
                name=name,
                desc=desc,
                resolution=str(row.get("ISSUE RECOMMENDATION", "")),
                external_id=str(row.get("ISSUE ID", "")),
                cve=str(cve),
                severity=str(row.get("ISSUE TYPE SEVERITY", "")),
                ref=references,
                data=str(row.get("DATA", "")),
            )


def createPlugin(*args, **kargs):
    return SecScoreCard(*args, **kargs)
