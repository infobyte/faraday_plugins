"""
Faraday Penetration Test IDE - Asset Import Plugin
Copyright (C) 2024  Infobyte LLC (https://www.faradaysec.com/)
See the file 'doc/LICENSE' for the license information
"""

import csv
from io import StringIO
from faraday_plugins.plugins.plugin import PluginCSVFormat
from faraday_plugins.plugins.repo.faraday_csv.plugin import iter_csv_rows

HEADER_DELIMITERS = (",", ";", "\t", "|")


class AssetCSVPlugin(PluginCSVFormat):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.id = "faradayasset_csv"
        self.name = "Faraday Asset CSV Importer"
        self.plugin_version = "1.0"
        self._schema_version = "1.0"
        self.csv_headers = {"asset", "description", "os", "mac_address"}

    def parseOutputString(self, output):
        clean_output = output.strip().strip("'")
        reader, headers = self._read_header(clean_output)
        if reader is None:
            self.logger.error("Empty CSV file")
            return

        missing_headers = self.csv_headers - set(headers)
        if missing_headers:
            self.logger.error(
                f"Missing required headers: {', '.join(missing_headers)}"
            )
            return

        # Malformed rows raise MalformedCSVError: the import fails instead of keeping the rows before them.
        for row in iter_csv_rows(reader):
            if not any(field.strip() for field in row):
                continue

            row_data = {
                headers[i]: row[i].strip()
                for i in range(min(len(headers), len(row)))
            }
            if not row_data.get("asset"):
                self.logger.warning(f"Row without asset skipped (CSV line {reader.line_num})")
                continue

            self.createAndAddHost(
                name=row_data["asset"],
                description=row_data.get("description", ""),
                os=row_data.get("os", ""),
                mac=row_data.get("mac_address", ""),
            )

    def _read_header(self, text):
        """
        Return the reader positioned after the header and the normalized header.
        The delimiter is the one that splits out the required columns: csv.Sniffer fails on long values.
        """
        comma_separated = None
        for delimiter in HEADER_DELIMITERS:
            reader = csv.reader(StringIO(text), delimiter=delimiter)
            header = next(iter_csv_rows(reader), None)
            if header is None:
                return None, []
            headers = [h.strip().lower() for h in header]
            if self.csv_headers <= set(headers):
                return reader, headers
            comma_separated = comma_separated or (reader, headers)
        # No delimiter gives the required columns: report them as missing from the "," header.
        return comma_separated


def createPlugin(*args, **kwargs):
    return AssetCSVPlugin(*args, **kwargs)
