import json
import re
from typing import Any, Callable
from urllib.parse import unquote_plus

REDACTED = "[REDACTED]"

SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-access-token",
    "api-key",
    "x-auth",
    "x-session-id",
}

SENSITIVE_FIELD_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "private_key",
    "pw_hash",
    "authorization",
    "auth",
    "jwt",
    "session_id",
    "passcode",
    "psw",
}

_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9\-._~+/]+=*")

# A field name is sensitive if it contains one of these, or has one of the short
# words as a whole part ("user_pass" yes, "compass" no).
_SECRET_SUBSTRINGS = (
    "password", "passwd", "passphrase", "secret", "token",
    "api_key", "apikey", "private_key",
)
_SECRET_WORDS = {"pwd", "pass"}

# key=value / key: value. The lookbehind keeps matching linear on long input.
_PAIR_RE = re.compile(r"(?<![\w.\-%+\[\]])([\w.\-%+\[\]]+)\s*([=:])\s*")
_FORM_VALUE_RE = re.compile(r"[^&\r\n]+")        # urlencoded field: up to the next "&"
_INLINE_VALUE_RE = re.compile(r"[^\s&;,\"']+")   # secret mentioned inside other text
_JSON_KEY_RE = re.compile(r'"((?:[^"\\]|\\.){1,100})"\s*:\s*')
_SINGLE_KEY_RE = re.compile(r"'([^'\"\\{}\[\],:\r\n]{1,100})'\s*:\s*")  # single-quoted JSON
_XML_OPEN_RE = re.compile(r"<(?:[\w.\-]{1,40}:)?([\w.\-]{1,100})(?:\s[^<>]*)?(?<!/)>")
# user:password@host; the lengths are bounded to keep matching linear.
_USERINFO_RE = re.compile(
    r"(?<![^\s/=\"'<(\[,;])([^\s/?#:@\"'<>=,;]{0,128}:)([^\s/?#\"<>]{1,256})@(?=[\w\[])"
)
_PART_RE = re.compile(
    r'(?i)content-disposition:[^\r\n]*?[;\s]name="?([^";\r\n]+)"?[^\r\n]*\r?\n'
    r"(?:[^\r\n]+\r?\n)*\r?\n"
)


def is_sensitive_key(key: str) -> bool:
    k = unquote_plus(key).strip().lower().replace("-", "_")
    if k in SENSITIVE_FIELD_KEYS or any(s in k for s in _SECRET_SUBSTRINGS):
        return True
    return any(part in _SECRET_WORDS for part in re.split(r"[_.\[\]]+", k))


def _redact_multipart(text: str) -> str:
    out: list[str] = []
    pos = 0
    for m in _PART_RE.finditer(text):
        if m.start() < pos or not is_sensitive_key(m.group(1)):
            continue
        # The part ends at the delimiter line that precedes its headers.
        before = text[:m.start()].rstrip("\r\n").rsplit("\n", 1)[-1].strip()
        end = text.find("\n" + before, m.end()) if before.startswith("--") else -1
        if end < 0:
            end = len(text)  # truncated body: hide the rest
        elif text[end - 1] == "\r":
            end -= 1
        out += [text[pos:m.end()], REDACTED]
        pos = end
    return "".join(out) + text[pos:]


def _json_value_end(text: str, start: int) -> int:
    """Index just past the JSON value at `start` (end of text if unterminated)."""
    depth, quote, escaped = 0, "", False
    for i in range(start, len(text)):
        c = text[i]
        if quote:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == quote:
                quote = ""
                if depth == 0:
                    return i + 1
        elif c in "\"'":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            if depth == 0:
                return i
            depth -= 1
            if depth == 0:
                return i + 1
        elif depth == 0 and (c == "," or c.isspace()):
            return i
    return len(text)


def _redact_json(text: str, key_re: re.Pattern[str] = _JSON_KEY_RE, quote: str = '"') -> str:
    out: list[str] = []
    pos = 0
    for m in key_re.finditer(text):
        if m.start() < pos:
            continue
        try:
            key = json.loads('"' + m.group(1) + '"')  # resolve \uXXXX escapes
        except ValueError:
            key = m.group(1)
        if not is_sensitive_key(key):
            continue
        end = _json_value_end(text, m.end())
        if end > m.end():
            out += [text[pos:m.end()], quote + REDACTED + quote]
            pos = end
    return "".join(out) + text[pos:]


def _redact_xml(text: str) -> str:
    """Hide the content of <password>...</password> style elements."""
    out: list[str] = []
    pos = 0
    for m in _XML_OPEN_RE.finditer(text):
        if m.start() < pos or not is_sensitive_key(m.group(1)):
            continue
        close = re.compile(r"(?i)</(?:[\w.\-]{1,40}:)?" + re.escape(m.group(1)) + r"\s*>").search(text, m.end())
        end = close.start() if close else len(text)  # unterminated: hide the rest
        if end > m.end():
            out += [text[pos:m.end()], REDACTED]
            pos = end
    return "".join(out) + text[pos:]


def redact_userinfo(text: str, mask: Callable[[str], str] = lambda _: REDACTED) -> str:
    """Hide the password in user:password@host."""
    return _USERINFO_RE.sub(lambda m: m.group(1) + mask(m.group(2)) + "@", text)


def _redact_pairs(text: str) -> str:
    out: list[str] = []
    pos = 0
    for m in _PAIR_RE.finditer(text):
        if m.start() < pos or not is_sensitive_key(m.group(1)):
            continue
        start = m.start()
        is_form = m.group(0) == m.group(1) + "=" and (start == 0 or text[start - 1] in "&?")
        value = (_FORM_VALUE_RE if is_form else _INLINE_VALUE_RE).match(text, m.end())
        if value:
            out += [text[pos:m.end()], REDACTED]
            pos = value.end()
    return "".join(out) + text[pos:]


def redact_text(text: str) -> str:
    if not text:
        return text
    text = _BEARER_RE.sub(r"\1 " + REDACTED, text)
    text = _redact_multipart(text)
    text = _redact_xml(text)
    text = _redact_json(text)
    text = _redact_json(text, _SINGLE_KEY_RE, "'")
    return _redact_pairs(text)


def redact_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for k, v in headers:
        if k.lower() in SENSITIVE_HEADER_KEYS or is_sensitive_key(k):
            result.append((k, REDACTED))
        else:
            result.append((k, redact_text(redact_userinfo(v))))
    return result


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        if is_sensitive_key(k):
            out[k] = REDACTED
        elif isinstance(v, dict):
            out[k] = redact_dict(v)
        elif isinstance(v, str):
            out[k] = redact_text(v)
        else:
            out[k] = v
    return out
