import base64
import codecs
import io
import re
import html
import logging
from zipfile import BadZipFile, ZipFile

import html2text
from lxml import objectify
from faraday_plugins.plugins.plugin import PluginByExtension


# Default cap for each XML member read from an .fpr. Override it with the
# ``fortify_max_zip_member_size`` plugin option (bytes).
MAX_ZIP_MEMBER_SIZE = 100 * 1024 * 1024

# Bytes inspected to tell FVDL and ReportDefinition XML apart. Detection
# (report_belongs_to) and parsing must use the same window.
SNIFF_SIZE = 2048

logger = logging.getLogger(__name__)


def _strip_xml_prefix(data):
    """Drop a UTF-8 BOM and leading whitespace, which some editors and
    exporters add and which libxml2 rejects before the XML declaration."""
    if data.startswith(codecs.BOM_UTF8):
        data = data[len(codecs.BOM_UTF8):]
    return data.lstrip()


def _parse_xml(data):
    """Parse report XML without resolving entities or touching the network.

    lxml before 5.0 resolves external entities by default, so a report could
    pull local files into the imported vulns (XXE). A new parser per call,
    since lxml parsers must not be shared between threads.
    """
    parser = objectify.makeparser(
        remove_blank_text=True, resolve_entities=False, no_network=True
    )
    return objectify.fromstring(_strip_xml_prefix(data), parser)


class FortifyPlugin(PluginByExtension):
    """
    Example plugin to parse nmap output.
    """

    def __init__(self, *arg, **kwargs):
        super().__init__(*arg, **kwargs)
        self.id = "Fortify"
        self.name = "Fortify Output Plugin"
        self.plugin_version = "0.1.0"
        self.extension = [".fpr", ".fvdl", ".xml"]
        self.open_options = {"mode": "rb"}
        self.max_zip_member_size = self._read_max_zip_member_size(kwargs)

    @staticmethod
    def _read_max_zip_member_size(kwargs):
        value = kwargs.get("fortify_max_zip_member_size")
        if value is None:
            return MAX_ZIP_MEMBER_SIZE
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(
                f"fortify_max_zip_member_size must be a positive integer, got {value!r}"
            )
        return value

    # The .xml extension is shared by many other plugins (metasploit, nmap, etc.).
    # Only claim XML files that look like Fortify output (FVDL or Fortify Report).
    def report_belongs_to(self, extension="", **kwargs):
        if extension == ".fpr" or extension == ".fvdl":
            return True
        if extension == ".xml":
            report_path = kwargs.get("report_path", "")
            if not report_path:
                return False
            try:
                with open(report_path, "rb") as f:
                    head = f.read(SNIFF_SIZE)
            except OSError:
                return False
            return b"<FVDL" in head or (
                b"<ReportDefinition" in head and b"Fortify" in head
            )
        return False

    def _process_fvdl_vulns(self, fp):

        for host in fp.hosts.keys():
            fp.hosts[host] = self.createAndAddHost(host)

        for vuln_key, vuln in fp.vulns.items():
            self.createAndAddVulnToHost(
                host_id=fp.hosts[vuln['host']],
                name=vuln['name'],
                desc=fp.format_description(vuln_key),
                ref=fp.descriptions[vuln['class']]['references'],
                severity=vuln['severity'],
                resolution="",
                data="",
                external_id=vuln_key.text
            )

    def _process_webinspect_vulns(self, fp):
        for vuln_data in fp.sast_vulns:
            host_id = self.createAndAddHost(
                vuln_data['host'] or vuln_data['website'])

            service_name = vuln_data['service'].get('name', 'unknown')
            protocol_name = 'line number'
            if vuln_data['service']['port'] == '443':
                service_name = 'https'
                protocol_name = 'tcp'
            if vuln_data['service']['port'] == '80':
                service_name = 'http'
                protocol_name = 'tcp'

            service_id = self.createAndAddServiceToHost(
                host_id,
                service_name,
                protocol=protocol_name,
                ports=[vuln_data['service']['port']])
            self.createAndAddVulnWebToService(
                host_id, service_id,
                vuln_data['name'],
                website=vuln_data['website'] or '',
                path=vuln_data['path'] or '',
                query=vuln_data['query'] or '',
                method=vuln_data['method'] or '',
                request=vuln_data['request'] or '',
                ref=vuln_data['references'],
                response=vuln_data['response'] or '',
                desc=vuln_data['description'],
                #resolution=vuln_data[''],
                severity=vuln_data['severity']
            )

    def parseOutputString(self, output):
        # Pre-sniff: .fpr is a zip; .fvdl/ReportDefinition is XML.
        head = output[:SNIFF_SIZE] if isinstance(output, (bytes, bytearray)) else b""
        if not head and isinstance(output, str):
            head = output[:SNIFF_SIZE].encode("utf-8", errors="replace")

        # Standalone Fortify ReportDefinition XML (custom Fortify report exports
        # with <Issue iid=...> elements inside).
        if b"<ReportDefinition" in head:
            self._parse_report_xml(output)
            return True

        fp = FortifyParser(output, max_zip_member_size=self.max_zip_member_size)
        if fp.fvdl is not None:
            self._process_fvdl_vulns(fp)
        if fp.webinspect is not None:
            self._process_webinspect_vulns(fp)

        return True

    def _parse_report_xml(self, output):
        """Parse standalone Fortify ReportDefinition XML (no zip wrapper).

        Each <Issue> element gives us category/folder/abstract plus a Primary
        block with FileName / FilePath / LineStart / Snippet / TargetFunction.
        """
        if isinstance(output, str):
            output = output.encode("utf-8")
        root = _parse_xml(output)
        host_cache = {}

        # Severity is exposed as Folder ("Critical"/"High"/"Medium"/"Low")
        # or Friority. Normalise to Faraday severities.
        sev_map = {
            "Critical": "critical", "High": "high",
            "Medium": "med", "Low": "low", "Informational": "info",
        }

        for issue in root.iter("{*}Issue") if hasattr(root, "iter") else []:
            category = getattr(issue, "Category", None)
            category_text = category.text if category is not None and category.text else "Fortify finding"
            folder = getattr(issue, "Folder", None)
            severity_raw = (folder.text if folder is not None and folder.text else "")
            if not severity_raw:
                friority = getattr(issue, "Friority", None)
                severity_raw = friority.text if friority is not None and friority.text else ""
            severity = sev_map.get(severity_raw, "info")

            primary = getattr(issue, "Primary", None)
            if primary is None:
                file_name = "unknown"
                file_path = ""
                line_start = ""
                snippet = ""
                target = ""
            else:
                file_name = (getattr(primary, "FileName", None) and primary.FileName.text) or "unknown"
                file_path = (getattr(primary, "FilePath", None) and primary.FilePath.text) or file_name
                line_start = (getattr(primary, "LineStart", None) and primary.LineStart.text) or ""
                snippet = (getattr(primary, "Snippet", None) and primary.Snippet.text) or ""
                target = (getattr(primary, "TargetFunction", None) and primary.TargetFunction.text) or ""

            host_key = file_path or file_name
            if host_key not in host_cache:
                host_cache[host_key] = self.createAndAddHost(host_key)

            abstract = getattr(issue, "Abstract", None)
            desc = abstract.text.strip() if abstract is not None and abstract.text else ""
            kingdom = getattr(issue, "Kingdom", None)
            kingdom_text = kingdom.text if kingdom is not None and kingdom.text else ""

            data_lines = [
                f"File: {file_path}",
                f"Line: {line_start}" if line_start else "",
                f"Target: {target}" if target else "",
                f"Kingdom: {kingdom_text}" if kingdom_text else "",
                f"Snippet:\n{snippet}" if snippet else "",
            ]
            self.createAndAddVulnToHost(
                host_id=host_cache[host_key],
                name=category_text,
                desc=desc,
                severity=severity,
                data="\n".join(filter(None, data_lines)),
                external_id=issue.get("iid", "") or issue.get("ruleID", ""),
            )


class FortifyParser:
    """
    Parser for fortify on demand
    """

    def __init__(self, output, max_zip_member_size=MAX_ZIP_MEMBER_SIZE):
        self.max_zip_member_size = max_zip_member_size
        self.vulns = {}
        self.sast_vulns = []
        self.hosts = {}
        self.fvdl = None
        self.webinspect = None
        self.audit = None
        self.suppressed = []
        self.vuln_classes = []
        self.descriptions = {}

        self._uncompress_fpr(output)
        self._extract_vulns()
        self._prepare_description_templates()

        # regexes used in format_description
        self.remove_extra_chars = re.compile(r'&amp;(\w*);')
        self.replacements_idx = re.compile(r'<Replace key="(.*?)"[\s\/].*?>')
        self.replacements_holders = re.compile(r'<Replace key=".*?"[\s\/].*?>')
        self.replacements_idx2 = re.compile(r'<Replace key="(.*?)"(\slink="(.*?)")?[\s\/].*?>')

    def _uncompress_fpr(self, output):
        if isinstance(output, str):
            output = output.encode("utf-8")
        # Standalone .fvdl files are XML, not zip (a zip starts with "PK").
        if _strip_xml_prefix(output).startswith(b"<"):
            self.fvdl = _parse_xml(output)
            return
        try:
            fprcontent = ZipFile(io.BytesIO(output))
        except BadZipFile as e:
            # Importing it as an empty scan would hide that nothing was read.
            raise ValueError(
                "Fortify report is neither FVDL XML nor an FPR (zip) file"
            ) from e
        # Errors reading a member (over the size cap, corrupt or malformed
        # XML) propagate, so the import fails instead of looking empty.
        with fprcontent:
            self.fvdl = self._load_member(fprcontent, 'audit.fvdl')
            self.webinspect = self._load_member(fprcontent, 'webinspect.xml')
            self.audit = self._load_member(fprcontent, 'audit.xml')

    def _load_member(self, zf, name):
        try:
            info = zf.getinfo(name)
        except KeyError:
            return None
        if info.file_size > self.max_zip_member_size:
            raise ValueError(
                f"Fortify FPR member {name!r} is {info.file_size} bytes, over the "
                f"{self.max_zip_member_size} byte limit (fortify_max_zip_member_size)"
            )
        return _parse_xml(zf.read(info))

    @staticmethod
    def _raise_if_nothing_parsed(failures, parsed_any, what, suppressed=0):
        # Skipping malformed entries keeps the valid ones, but a report where
        # no entry could be imported must not look like a successful empty
        # scan. Suppressed entries are skipped on purpose, not malformed.
        if failures and not parsed_any:
            detail = f"{len(failures)} malformed"
            if suppressed:
                detail += f", {suppressed} suppressed"
            raise ValueError(
                f"Fortify {what}: no entry could be imported ({detail})"
            ) from failures[-1]

    def _process_fvdl(self):
        failures = []
        suppressed = 0
        for vuln in self.fvdl.Vulnerabilities.iterchildren():
            try:
                parsed = self._parse_fvdl_vuln(vuln)
            except Exception as e:
                logger.warning("Skipping malformed Fortify vulnerability: %s", e)
                failures.append(e)
                continue
            if parsed is None:
                suppressed += 1
                continue
            vulnID, vuln_entry, path, class_id = parsed
            # Commit only fully parsed vulns, so a failure never leaves a
            # half-built entry or an orphan host behind.
            self.vulns[vulnID] = vuln_entry
            if path not in self.hosts.keys():
                # placeholder for storing hosts ids when created in main plugin method
                self.hosts[path] = None
            if class_id not in self.vuln_classes:
                self.vuln_classes.append(class_id)
        self._raise_if_nothing_parsed(failures, bool(self.vulns), "FVDL", suppressed)

    def _parse_fvdl_vuln(self, vuln):
        vulnID = vuln.InstanceInfo.InstanceID

        if vulnID in self.suppressed:
            return None

        # the last children of Primary (Entry tags) always contains vuln filename ,path and line
        _last_entry = None
        for _last_entry in vuln.AnalysisInfo.Unified.Trace.Primary.iterchildren():
            pass

        path = _last_entry.Node.SourceLocation.get('path')
        class_id = vuln.ClassInfo.ClassID

        vuln_entry = {
            'host': path,
            'name': "{} {}".format(vuln.ClassInfo.Type, getattr(vuln.ClassInfo, "Subtype", "")),
            'class': class_id,
            'replacements': {},
            'severity': self.calculate_severity(vuln),
        }

        # fortify bug that when it has no replacements, shows blank in fortify dashboard
        if not hasattr(vuln.AnalysisInfo.Unified, "ReplacementDefinitions"):
            vuln_entry['replacements'] = None
            return vulnID, vuln_entry, path, class_id

        try:
            for repl in vuln.AnalysisInfo.Unified.ReplacementDefinitions.iterchildren(
                    tag="{xmlns://www.fortifysoftware.com/schema/fvdl}Def"):

                repl_val = repl.get('key')
                if repl.get('link'):
                    repl_val = repl.get('link')

                vuln_entry['replacements'][repl_val] = repl.get('value')
        except AttributeError:
            vuln_entry['replacements'] = None
        return vulnID, vuln_entry, path, class_id

    def _process_webinspect(self):
        failures = []
        for session in self.webinspect.getchildren():
            try:
                session_vulns = self._parse_webinspect_session(session)
            except Exception as e:
                logger.warning("Skipping malformed WebInspect session: %s", e)
                failures.append(e)
                continue
            # Commit per session, so a failure halfway through a session
            # never leaves part of its issues behind.
            self.sast_vulns.extend(session_vulns)
        self._raise_if_nothing_parsed(failures, bool(self.sast_vulns), "WebInspect")

    def _parse_webinspect_session(self, session):
        session_vulns = []
        hostname = session.Host.text
        port = session.Port.text
        service_data = {}
        if port:
            service_data['port'] = port

        path = session.Request.Path.text
        query = session.Request.FullQuery.text
        method = session.Request.Method.text
        request = b''
        if session.RawRequest.text:
            request = base64.b64decode(session.RawRequest.text)
        response = ''
        if session.RawResponse.text:
            response = base64.b64decode(session.RawResponse.text)
        status_code = session.Response.StatusCode.text

        for issues in session.Issues:
            for issue_data in issues.getchildren():
                params = ''
                check_type = issue_data.CheckTypeID
                if check_type.text.lower() != 'vulnerability':
                    # TODO: when plugins accept tags, we should this as a tag.
                    pass
                name = issue_data.Name.text
                external_id = issue_data.VulnerabilityID.text
                faraday_severities = {
                    0: 'info',
                    1: 'low',
                    2: 'med',
                    3: 'high',
                    4: 'critical'
                }
                severity = faraday_severities[issue_data.Severity]
                references = []
                try:
                    classifications = issue_data.Classifications.getchildren()
                except AttributeError:
                    classifications = []

                for classification in classifications:
                    references.append(classification.text)

                # Build description
                description = ''
                for report_section in issue_data.findall('./ReportSection'):
                    description += f'{report_section.Name.text} \n'
                    description += f'{report_section.SectionText.text} \n'
                description += f'{issue_data.get("id")} \n'

                h = html2text.HTML2Text()
                description = h.handle(description)

                for repro_step in issue_data.findall('./ReproSteps'):
                    step = repro_step.ReproStep

                    if step is not None:
                        try:
                            params = step.PostParams.text
                        except AttributeError:
                            pass

                    if not hostname:
                        # This seems to be a mobile app
                        hostname = session.URL.text

                    if not port:
                        service_data['name'] = step.Url.text
                        service_data['port'] = step.sourceline

                    session_vulns.append({
                        "host": hostname,
                        "severity": severity,
                        "service": service_data,
                        "name": name,
                        "description": description,
                        "external_id": external_id,
                        "references": references,
                        "method": method,
                        "query": query,
                        "response": response,
                        "request": request.decode('utf-8'),
                        "path": path,
                        "params": params,
                        "status_code": status_code,
                        "website": session.URL.text
                    })
        return session_vulns

    def _extract_vulns(self):
        # make list of false positives
        try:
            issue_list = self.audit.IssueList.iterchildren()
        except AttributeError:
            issue_list = []

        for issue in issue_list:
            if issue.get('suppressed', 'false').lower() == 'true':
                self.suppressed.append(issue.get('instanceId'))

        if self.fvdl is not None:
            self._process_fvdl()

        if self.webinspect is not None:
            self._process_webinspect()

    def calculate_severity(self, vuln):

        severity = None  # ["critical", "high", "medium", "low", "informational", "unclassified"]
        rulepath = objectify.ObjectPath("FVDL.EngineData.RuleInfo.Rule")
        impact = None
        probability = None
        accuracy = None

        # XML path /FVDL/EngineData/RuleInfo/Rule (many)/MetaInfo/Group (many) the attribute "name"
        # are keys for vuln properties

        for rule in rulepath(self.fvdl):
            if rule.get('id') == vuln.ClassInfo.ClassID:
                # Some Fortify reports omit MetaInfo for certain rules.
                meta_info = getattr(rule, "MetaInfo", None)
                if meta_info is None:
                    continue
                for group in meta_info.iterchildren():
                    if group.get('name') == "Probability":
                        probability = group
                    if group.get('name') == "Impact":
                        impact = group
                    if group.get('name') == "Accuracy":
                        accuracy = group

        if accuracy is None or probability is None:
            # Without rule metadata, fall back to InstanceSeverity if available.
            inst_sev = getattr(vuln.InstanceInfo, "InstanceSeverity", None)
            if inst_sev is not None:
                try:
                    score = float(inst_sev)
                except (TypeError, ValueError):
                    return "info"
                if score >= 4:
                    return "critical"
                if score >= 3:
                    return "high"
                if score >= 2:
                    return "med"
                if score >= 1:
                    return "low"
            return "info"

        likelihood = (accuracy * vuln.InstanceInfo.Confidence * probability) / 25

        if impact and probability:

            if impact >= 2.5 and likelihood >= 2.5:
                severity = 'critical'
            elif impact >= 2.5 > likelihood:
                severity = 'high'
            elif impact < 2.5 <= likelihood:
                severity = 'medium'
            elif impact < 2.5 and likelihood < 2.5:
                severity = 'low'
        else:
            print("missing severity")

        # print("{}:{}:{}".format(vuln.InstanceInfo.InstanceID, vuln.InstanceInfo.InstanceSeverity, severity))
        return severity

    def concat_vuln_name(self, vuln):
        return "{} {} {}:{}".format(vuln.ClassInfo.Type, vuln.ClassInfo.Subtype,
                                    self.vulns[vuln.InstanceInfo.InstanceID]['filename'],
                                    self.vulns[vuln.InstanceInfo.InstanceID]['line'])

    def _prepare_description_templates(self):
        if self.fvdl is None:
            return
        for description in self.fvdl.Description:
            class_id = description.get("classID")
            self.descriptions[class_id] = {}
            if class_id not in self.vuln_classes:
                continue
            if hasattr(description, 'Tips'):
                tips = "\n".join(map(lambda x: x.text, description.Tips.getchildren()))
            else:
                tips = ""
            text = f"Summary:\n{description.Abstract}\n\nExplanation:\n{description.Explanation}\n\nRecommendations:\n{description.Recommendations}\n\nTips:{tips}"
            self.descriptions[description.get("classID")]['text'] = html.unescape(text)
            # group vuln references
            references = []
            if hasattr(description, "References"):
                references_elements = description.References.getchildren()
                for reference in references_elements:
                    for children in reference.getchildren():
                        name = children.tag.rsplit("}", 1)[-1]
                        value = children.text
                        references.append(f"{name}: {value}")
            self.descriptions[description.get("classID")]['references'] = references

    def format_description(self, vulnID):

        text = self.descriptions[self.vulns[vulnID]['class']]['text']
        replacements = self.vulns[vulnID]['replacements']
        if not replacements:
            return text

        # special chars that must shown as-is, have the hmtlentity value duplicated
        text = self.remove_extra_chars.sub(r"&\1;", text)

        for placeholder in self.replacements_holders.findall(text, re.MULTILINE):

            torepl = '<Replace key="{}"/>'
            match = self.replacements_idx2.search(placeholder)

            replace_with = ""
            if match:
                idx = match.group(1)
                if match.group(3):
                    idx = match.group(3)
                    _filekey = f"{idx}.file"
                    _linekey = f"{idx}.line"
                    text = text.replace(placeholder, "").replace(
                        torepl.format(_filekey), replacements[_filekey]).replace(
                        torepl.format(_linekey), replacements[_linekey])
                    continue

                try:
                    replace_with = replacements[idx]
                except KeyError:
                    # Nothing to replace, use empty string
                    text = text.replace(placeholder, "")

            text = text.replace(placeholder, replace_with)

        text += f'{text}\n Instance ID: {vulnID} \n'
        h = html2text.HTML2Text()
        return text


def createPlugin(*args, **kwargs):
    return FortifyPlugin(*args, **kwargs)
