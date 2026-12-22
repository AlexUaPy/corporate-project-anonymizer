"""Narrow exceptions for technical literals. Explicit user rules run independently."""
import re
from pathlib import Path

_VERSION = re.compile(
    r"""(?ix)(?<!\w)(?:version|release|app_version|appversion|версия|версія)"""
    r"""["']?[ \t]*(?:[:=][ \t]*)?["']?v?$"""
)
_STANDARD = re.compile(r"(?:UTF-(?:8|16|32)|ISO-\d{3,6}|RFC-\d{3,5})$")
_ISSUE = re.compile(r"(?i)\b(?:jira|ticket|issue|task|задача|задачі|тикет|тікет)[ \t:#=-]*$")
_CODE = {".java", ".py", ".js", ".jsx", ".mjs", ".scala"}
_KNOWN = frozenset("Override Test BeforeEach AfterEach Before After Deprecated SuppressWarnings "
                   "Autowired Bean Service Controller Component RestController RequestMapping "
                   "GetMapping PostMapping Data Builder Getter Setter FunctionalInterface "
                   "staticmethod classmethod property dataclass abstractmethod cached_property "
                   "deprecated tailrec inline serializable".split())


def technical(name: str, text: str, path: Path, start: int, end: int) -> bool:
    value = text[start:end]
    before = text[max(0, start-100):start]
    if name == "jira_ticket":
        return bool(_STANDARD.fullmatch(value) and not _ISSUE.search(before))
    if name in {"ipv4_private", "ipv4_generic"}:
        return bool(":" not in value and _VERSION.search(before)
                    and not text[end:].startswith(("/", ":")))
    if name != "slack_mention" or path.suffix.lower() not in _CODE:
        return False
    prefix = before[:-1].split("\n")[-1].strip()
    if prefix in {"*", "/**", "/*"}:
        return value in {"param", "return", "throws", "see", "deprecated", "type", "template"}
    if prefix:
        return False
    return value in _KNOWN or text[end:end+1] == "("
