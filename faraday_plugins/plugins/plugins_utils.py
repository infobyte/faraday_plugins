"""
Faraday Penetration Test IDE
Copyright (C) 2013  Infobyte LLC (https://www.faradaysec.com/)
See the file 'doc/LICENSE' for the license information

"""
# Standard library imports
import csv
import logging
import os
import re
import threading
from contextlib import contextmanager
from urllib.parse import urlsplit
from bs4 import BeautifulSoup
from markdown import markdown
from enum import Enum

SERVICE_MAPPER = None
CVE_regex = re.compile(r'CVE-\d{4}-\d{4,7}')
CWE_regex = re.compile(r'CWE-\d{1,4}')
logger = logging.getLogger(__name__)

# Above csv's 128 KiB default (long descriptions, plugin outputs), but bounded.
MAX_CSV_FIELD_SIZE = 5 * 1024 * 1024
# csv.field_size_limit is process-wide: parses that overlap in threads would restore each other's limit.
_csv_field_size_lock = threading.RLock()


@contextmanager
def csv_field_size_limit(limit=MAX_CSV_FIELD_SIZE):
    """Raise the csv field size limit while parsing and restore the caller's afterwards, one parse at a time."""
    with _csv_field_size_lock:
        previous_limit = csv.field_size_limit(limit)
        try:
            yield
        finally:
            csv.field_size_limit(previous_limit)


CVSS_RANGE = [(0.0, 0.1, 'info'),
               (0.1, 4.0, 'low'),
               (4.0, 7.0, 'med'),
               (7.0, 9.0, 'high'),
               (9.0, 10.1, 'critical')]

class VulnerabilitySeverity(Enum):
    """
    Enumeration for vulnerability severity levels.

    This Enum defines a set of standardized severity levels for vulnerabilities,
    ranging from unclassified to critical. Each level is associated with an
    integer value, facilitating comparison and ordering.

    Attributes:
        UNCLASSIFIED (int): Represents a vulnerability whose severity has not yet been determined.
        INFO (int): Represents a finding that does not pose a direct security risk but provides useful information.
        LOW (int): Represents a vulnerability with a low impact or difficulty to exploit.
        MED (int): Represents a vulnerability with a moderate impact and/or ease of exploitation.
        HIGH (int): Represents a vulnerability with a high impact and/or ease of exploitation.
        CRITICAL (int): Represents a vulnerability with a very high impact, often leading to severe consequences.
    """
    UNCLASSIFIED = 0
    INFO = 1
    LOW = 2
    MED = 3
    HIGH = 4
    CRITICAL = 5


def strtobool(value: str) -> bool:
    """Convert a string representation of truth to a bool.

    Same contract as the removed ``distutils.util.strtobool`` (Python 3.12+):
    true values are 'y', 'yes', 't', 'true', 'on' and '1'; false values are
    'n', 'no', 'f', 'false', 'off' and '0', case-insensitive. Anything else
    raises ValueError.
    """
    lowered = value.lower()
    if lowered in ('y', 'yes', 't', 'true', 'on', '1'):
        return True
    if lowered in ('n', 'no', 'f', 'false', 'off', '0'):
        return False
    raise ValueError(f"invalid truth value {value!r}")


def get_vulnweb_url_fields(url):
    """Given a URL, return kwargs to pass to createAndAddVulnWebToService."""
    parse = urlsplit(url)
    return {
        "website": f"{parse.scheme}://{parse.netloc}",
        "path": parse.path,
        "query": parse.query
    }


def filter_services():
    global SERVICE_MAPPER
    if not SERVICE_MAPPER:
        logger.debug("Load service mappers")
        filename = os.path.join(os.path.dirname(__file__), "port_mapper.txt")
        with open(filename, encoding='utf-8') as fp:
            SERVICE_MAPPER = list(map(lambda x: x.strip().split('\t'), list(filter(len, fp.readlines()))))
    return SERVICE_MAPPER


def get_all_protocols():
    protocols = [
        'ip',
        'tcp',
        'udp',
        'icmp',
        'sctp',
        'hopopt',
        'igmp',
        'ggp',
        'ip-encap',
        'st',
        'egp',
        'igp',
        'pup',
        'hmp',
        'xns-idp',
        'rdp',
        'iso-tp4',
        'dccp',
        'xtp',
        'ddp',
        'idpr-cmtp',
        'ipv6',
        'ipv6-route',
        'ipv6-frag',
        'idrp',
        'rsvp',
        'gre',
        'ipsec-esp',
        'ipsec-ah',
        'skip',
        'ipv6-icmp',
        'ipv6-nonxt',
        'ipv6-opts',
        'rspf cphb',
        'vmtp',
        'eigrp',
        'ospfigp',
        'ax.25',
        'ipip',
        'etherip',
        'encap',
        'pim',
        'ipcomp',
        'vrrp',
        'l2tp',
        'isis',
        'fc',
        'udplite',
        'mpls-in-ip',
        'hip',
        'shim6',
        'wesp',
        'rohc',
        'mobility-header'
    ]

    yield from protocols


def get_severity_from_cvss(cvss):
    try:
        if not isinstance(cvss, float):
            cvss = float(cvss)

        for (lower, upper, severity) in CVSS_RANGE:
            if lower <= cvss < upper:
                return severity
    except ValueError:
        return 'unclassified'


def its_cve(cves: list):
    r = [cve for cve in cves if CVE_regex.match(cve)]
    return r


def its_cwe(cwes: list):
    r = [cwe for cwe in cwes if CWE_regex.match(cwe)]
    return r

def markdown2text(text):
    html = markdown(text)
    text = ''.join(BeautifulSoup(html, features="lxml").findAll(text=True))
    return text
