import base64
import json
import os
import subprocess  # nosec B404 - runs a fixed script with the test interpreter
import sys
from pathlib import Path

import pytest

from faraday_plugins.plugins.manager import PluginsManager
from faraday_plugins.plugins.plugins_utils import strtobool

REPO_ROOT = Path(__file__).resolve().parent.parent

# Python 3.12 removed distutils; setuptools re-provides it through a .pth hook,
# which hides the breakage in any venv that has setuptools installed (CI does).
# Blocking it in sys.modules reproduces a venv without it on every version.
IMPORT_PLUGINS_WITHOUT_DISTUTILS = """
import importlib
import pkgutil
import sys

for name in [m for m in sys.modules if m == "distutils" or m.startswith("distutils.")]:
    del sys.modules[name]
sys.modules["distutils"] = None

from faraday_plugins.plugins import repo

failures = []
for _, name, is_package in pkgutil.iter_modules(repo.__path__):
    if not is_package:
        continue
    module_name = f"faraday_plugins.plugins.repo.{name}.plugin"
    try:
        importlib.import_module(module_name)
    except ImportError as error:
        failures.append(f"{module_name}: {error!r}")
print(repo.__file__)
print("\\n".join(failures))
sys.exit(1 if failures else 0)
"""


def test_every_plugin_imports_without_distutils():
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    result = subprocess.run(  # nosec B603 - fixed script run with the test interpreter
        [sys.executable, "-c", IMPORT_PLUGINS_WITHOUT_DISTUTILS],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=300, check=False,
    )
    imported_from, _, failures = result.stdout.partition("\n")
    assert Path(imported_from).resolve().is_relative_to(REPO_ROOT), imported_from
    assert result.returncode == 0, failures + result.stderr


@pytest.mark.parametrize("value", ["y", "yes", "t", "true", "on", "1", "TRUE", "True", "Yes", "ON"])
def test_strtobool_accepts_true_values(value):
    assert strtobool(value) is True


@pytest.mark.parametrize("value", ["n", "no", "f", "false", "off", "0", "FALSE", "False", "No", "OFF"])
def test_strtobool_accepts_false_values(value):
    assert strtobool(value) is False


@pytest.mark.parametrize("value", ["", "2", "maybe", " true", "true\n", "verdadero"])
def test_strtobool_rejects_other_values(value):
    with pytest.raises(ValueError, match="invalid truth value"):
        strtobool(value)


REQUEST = "GET /index.php HTTP/1.1\nHost: www.example.com\n\n"
RESPONSE = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html></html>"


def _binary_node(tag, text, base64_attribute):
    attribute = "" if base64_attribute is None else f' base64="{base64_attribute}"'
    return f"<{tag}{attribute}><![CDATA[{text}]]></{tag}>"


def _burp_report(request, response):
    return f"""<?xml version="1.0"?>
<issues burpVersion="2.1.02" exportTime="Thu Nov 07 15:19:06 GMT-03:00 2019">
  <issue>
    <serialNumber>1</serialNumber>
    <type>3145984</type>
    <name>Cleartext submission of password</name>
    <host ip="10.0.0.1">http://www.example.com</host>
    <path><![CDATA[/index.php]]></path>
    <location><![CDATA[/index.php]]></location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueBackground><![CDATA[Background]]></issueBackground>
    <requestresponse>
      {request}
      {response}
    </requestresponse>
  </issue>
</issues>
"""


def _process_report(tmp_path, content):
    report_path = tmp_path / "burp.xml"
    report_path.write_text(content)
    plugin = PluginsManager().get_plugin("Burp")
    plugin.processReport(report_path)
    return json.loads(plugin.get_json())


def _request_and_response(report):
    [host] = report["hosts"]
    [service] = host["services"]
    [vuln] = service["vulnerabilities"]
    return vuln["request"], vuln["response"]


def _b64(text):
    return base64.b64encode(text.encode()).decode()


@pytest.mark.parametrize("encoded_value", ["true", "TRUE", "1"])
def test_base64_encoded_request_and_response_are_decoded(tmp_path, encoded_value):
    report = _process_report(tmp_path, _burp_report(
        _binary_node("request", _b64(REQUEST), encoded_value),
        _binary_node("response", _b64(RESPONSE), encoded_value),
    ))
    assert _request_and_response(report) == (REQUEST, RESPONSE)


@pytest.mark.parametrize("encoded_value", ["false", "FALSE", "0", None])
def test_plain_request_and_response_are_kept_as_is(tmp_path, encoded_value):
    report = _process_report(tmp_path, _burp_report(
        _binary_node("request", REQUEST, encoded_value),
        _binary_node("response", RESPONSE, encoded_value),
    ))
    assert _request_and_response(report) == (REQUEST, RESPONSE)


def test_invalid_base64_flag_fails_the_import(tmp_path):
    with pytest.raises(ValueError, match="invalid truth value"):
        _process_report(tmp_path, _burp_report(
            _binary_node("request", REQUEST, "maybe"),
            _binary_node("response", RESPONSE, "false"),
        ))
