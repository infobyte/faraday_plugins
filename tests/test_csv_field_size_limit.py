"""
Test cases for the per-parse CSV field size limit of the CSV plugins
"""

import csv
import json
import threading
from pathlib import Path

import pytest

from faraday_plugins.plugins.repo.faraday_csv.plugin import FaradayCSVPlugin
from faraday_plugins.plugins.repo.google_scc_csv.plugin import GoogleSCCCSV
from faraday_plugins.plugins.repo.ip360.plugin import Ip360Plugin
from faraday_plugins.plugins.repo.orca_csv.plugin import OrcaCSV
from faraday_plugins.plugins.repo.securityscorecard_csv.plugin import SecScoreCard
from faraday_plugins.plugins.repo.tenableio_csv.plugin import TenableIOCSVExport

DATA = Path.cwd() / "tests" / "data"

# Above the 128 KB csv default, the reason the plugins raised the limit in the first place.
LARGE_FIELD = 1024 * 1024
OVERSIZED_FIELD = 6 * 1024 * 1024
# Neither the csv default nor the plugins' limit, so restoring it can't pass by accident.
CALLER_LIMIT = 3 * 131072

PLUGINS = [
    pytest.param(FaradayCSVPlugin, DATA / "dummy_faraday_csv_report.csv", "name", "data", id="faraday_csv"),
    pytest.param(GoogleSCCCSV, DATA / "google_scc" / "google_scc_export.csv",
                 "finding.category", "finding.description", id="google_scc_csv"),
    pytest.param(Ip360Plugin, DATA / "ip360" / "ip360_report.csv", "Vulnerability", "Description", id="ip360"),
    pytest.param(OrcaCSV, DATA / "orca" / "orca_discovery_export.csv", "Name", "Description", id="orca_csv"),
    pytest.param(SecScoreCard, DATA / "securityscorecard" / "securityscorecard_issues.csv",
                 "ISSUE TYPE TITLE", "DATA", id="securityscorecard_csv"),
    pytest.param(TenableIOCSVExport, DATA / "tenableio" / "tenableio_csv_export.csv",
                 "Name", "Plugin Output", id="tenableio_csv"),
]


@pytest.fixture
def caller_limit():
    original = csv.field_size_limit(CALLER_LIMIT)
    yield CALLER_LIMIT
    csv.field_size_limit(original)


def write_three_row_report(tmp_path, fixture, name_column, text_column, middle_text):
    """Three copies of the fixture's first finding, with distinct names and middle_text in the middle one."""
    with fixture.open(encoding="utf-8-sig", newline="") as handle:
        header_line = handle.readline()
        handle.seek(0)
        delimiter = max((",", ";"), key=header_line.count)
        reader = csv.DictReader(handle, delimiter=delimiter)
        # Some exports (Google SCC) separate findings with empty rows.
        template = next(row for row in reader if row[name_column])
        fieldnames = reader.fieldnames

    rows = []
    for index in range(3):
        row = dict(template)
        row[name_column] = f"{template[name_column]} (row {index})"
        if index == 1:
            row[text_column] = middle_text
        rows.append(row)

    report = tmp_path / fixture.name
    with report.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return report


def imported_vulns(plugin):
    vulns = []
    for host in json.loads(plugin.get_json())["hosts"]:
        vulns.extend(host["vulnerabilities"])
        for service in host["services"]:
            vulns.extend(service["vulnerabilities"])
    return vulns


@pytest.mark.parametrize("plugin_class, fixture, name_column, text_column", PLUGINS)
class TestCSVFieldSizeLimit:
    def test_imports_every_row_when_a_field_exceeds_the_csv_default(
            self, tmp_path, caller_limit, plugin_class, fixture, name_column, text_column):
        large_text = "x" * LARGE_FIELD
        report = write_three_row_report(tmp_path, fixture, name_column, text_column, large_text)
        plugin = plugin_class()

        plugin.processReport(report)

        vulns = imported_vulns(plugin)
        assert len(vulns) == 3
        assert any(large_text in (vuln.get("desc") or "") + (vuln.get("data") or "") for vuln in vulns)
        assert csv.field_size_limit() == caller_limit

    def test_field_over_the_limit_fails_the_whole_import(
            self, tmp_path, caller_limit, plugin_class, fixture, name_column, text_column):
        report = write_three_row_report(tmp_path, fixture, name_column, text_column, "x" * OVERSIZED_FIELD)
        plugin = plugin_class()

        with pytest.raises(csv.Error, match="field larger than field limit"):
            plugin.processReport(report)

        assert csv.field_size_limit() == caller_limit


class TestCSVFieldSizeLimitAcrossThreads:
    # Each thread waits this long for the other; with the lock the first one times out and goes on.
    WAIT_SECONDS = 2

    @staticmethod
    def pause_at_first_host(plugin, pause):
        create_host = plugin.createAndAddHost

        def create_host_after_pause(*args, **kwargs):
            pause()
            return create_host(*args, **kwargs)

        plugin.createAndAddHost = create_host_after_pause

    def test_parse_that_ends_first_doesnt_lower_the_limit_of_one_still_running(self, tmp_path, caller_limit):
        """The second parse starts inside the first one, and the first one ends before the second reads its 1 MB row."""
        report = write_three_row_report(tmp_path, DATA / "tenableio" / "tenableio_csv_export.csv",
                                        "Name", "Plugin Output", "x" * LARGE_FIELD)
        first_inside, second_inside, first_done = threading.Event(), threading.Event(), threading.Event()
        plugins = {"first": TenableIOCSVExport(), "second": TenableIOCSVExport()}
        errors = {}
        self.pause_at_first_host(
            plugins["first"], lambda: (first_inside.set(), second_inside.wait(self.WAIT_SECONDS)))
        self.pause_at_first_host(
            plugins["second"], lambda: (second_inside.set(), first_done.wait(self.WAIT_SECONDS)))

        def run(name, done=None):
            try:
                plugins[name].processReport(report)
            except Exception as e:
                errors[name] = e
            finally:
                if done is not None:
                    done.set()

        first = threading.Thread(target=run, args=("first", first_done))
        second = threading.Thread(target=run, args=("second",))
        first.start()
        assert first_inside.wait(10 * self.WAIT_SECONDS)
        second.start()
        first.join(10 * self.WAIT_SECONDS)
        second.join(10 * self.WAIT_SECONDS)

        assert not first.is_alive() and not second.is_alive()
        assert errors == {}
        assert [len(imported_vulns(plugin)) for plugin in plugins.values()] == [3, 3]
        assert csv.field_size_limit() == caller_limit
