"""Small YAML subset parser: block maps, block lists, inline [a, b] lists and {k: v} maps,
| and > block scalars, scalars, comments.

Enough for audit.config.yml, PACK.md front matter and GitHub workflow files. Uses PyYAML when
it is installed.
"""
import re

try:  # pragma: no cover - depends on environment
    import yaml as _pyyaml
except ImportError:  # pragma: no cover
    _pyyaml = None


class YamlError(ValueError):
    pass


def loads(text, force_builtin=False):
    if _pyyaml is not None and not force_builtin:
        return _pyyaml.safe_load(text)
    lines = _tokenize(text)
    if not lines:
        return None
    value, idx = _parse_block(lines, 0, lines[0][0])
    if idx != len(lines):
        raise YamlError("unexpected content at line %d" % lines[idx][2])
    return value


def _strip_comment(line):
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


_BLOCK_HEAD = re.compile(r"(?:^|:\s+|-\s+)([|>])([+-]?)\d*$")
_BLOCK = "\x00"  # marks a block scalar's text inside a token; newlines become \x01


def _tokenize(text):
    lines = []
    raw_lines = text.splitlines()
    i = 0
    while i < len(raw_lines):
        num, raw = i + 1, raw_lines[i]
        i += 1
        if raw.strip() in ("---", "..."):
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlError("tabs in indentation at line %d" % num)
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        m = _BLOCK_HEAD.search(content)
        if m:
            # block scalar: following lines indented deeper than its key (or blank) are raw text,
            # comments included. For "- key: |" the key sits after the dash.
            keycol = indent + (re.match(r"(?:-\s+)*", content).end() if m.start(1) > 0 and ":" in content[:m.start(1)]
                               else 0)
            body = []
            while i < len(raw_lines) and (not raw_lines[i].strip()
                                          or len(raw_lines[i]) - len(raw_lines[i].lstrip(" ")) > keycol):
                body.append(raw_lines[i])
                i += 1
            while body and not body[-1].strip():
                body.pop()
            cut = min((len(b) - len(b.lstrip(" ")) for b in body if b.strip()), default=0)
            body = [b[cut:] for b in body]
            folded = m.group(1) == ">"
            value = (" ".join(b.strip() for b in body) if folded else "\n".join(body))
            if m.group(2) != "-" and body:
                value += "\n"
            head = content[: m.start(1)].rstrip()
            content = (head + " " if head else "") + _BLOCK + value.replace("\n", "\x01")
        lines.append((indent, content, num))
    return lines


def _parse_block(lines, idx, indent):
    if lines[idx][1].startswith("- ") or lines[idx][1] == "-":
        return _parse_list(lines, idx, indent)
    return _parse_map(lines, idx, indent)


_KEY_RE = re.compile(r"^((?:\"[^\"]*\"|'[^']*'|[^:'\"]+?)):(?:\s+(.*)|$)")


def _split_key(content, num):
    m = _KEY_RE.match(content)
    if not m:
        raise YamlError("expected 'key: value' at line %d" % num)
    return _scalar(m.group(1)), (m.group(2) or "").strip()


def _parse_map(lines, idx, indent):
    result = {}
    while idx < len(lines):
        ind, content, num = lines[idx]
        if ind < indent:
            break
        if ind > indent:
            raise YamlError("bad indentation at line %d" % num)
        if content.startswith("- "):
            break
        key, rest = _split_key(content, num)
        idx += 1
        if rest:
            result[key] = _value(rest, num)
        elif idx < len(lines) and lines[idx][0] > indent:
            result[key], idx = _parse_block(lines, idx, lines[idx][0])
        elif idx < len(lines) and lines[idx][0] == indent and lines[idx][1].startswith("- "):
            result[key], idx = _parse_list(lines, idx, indent)
        else:
            result[key] = None
    return result, idx


def _parse_list(lines, idx, indent):
    result = []
    while idx < len(lines):
        ind, content, num = lines[idx]
        if ind != indent or not (content.startswith("- ") or content == "-"):
            if ind > indent:
                raise YamlError("bad indentation at line %d" % num)
            break
        item = content[1:].strip()
        idx += 1
        if not item:
            if idx < len(lines) and lines[idx][0] > indent:
                value, idx = _parse_block(lines, idx, lines[idx][0])
            else:
                value = None
            result.append(value)
        elif _KEY_RE.match(item) and not item.startswith(("[", "{", '"', "'", _BLOCK)) and \
                _BLOCK not in item.split(":", 1)[0]:
            # "- key: value" starts a map; continuation lines sit at indent + 2
            child_indent = indent + (len(content) - len(item))
            sub = [(child_indent, item, num)]
            while idx < len(lines) and lines[idx][0] >= child_indent:
                sub.append(lines[idx])
                idx += 1
            value, used = _parse_map(sub, 0, child_indent)
            if used != len(sub):
                raise YamlError("bad indentation near line %d" % num)
            result.append(value)
        else:
            result.append(_value(item, num))
    return result, idx


def _value(text, num):
    if text.startswith(_BLOCK):
        return text[1:].replace("\x01", "\n")
    if text.startswith("["):
        if not text.endswith("]"):
            raise YamlError("unclosed inline list at line %d" % num)
        inner = text[1:-1].strip()
        return [_scalar(p) for p in _split_inline(inner)] if inner else []
    if text.startswith("{"):
        if not text.endswith("}"):
            raise YamlError("unclosed inline map at line %d" % num)
        out = {}
        for part in _split_inline(text[1:-1].strip()):
            if part:
                k, v = _split_key(part, num)
                out[k] = _value(v, num) if v else None
        return out
    if text in ("|", ">") or text.startswith(("|", ">")):
        raise YamlError("block scalars are not supported (line %d)" % num)
    return _scalar(text)


def _split_inline(inner):
    parts, buf, quote = [], [], None
    for ch in inner:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _scalar(text):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        body = text[1:-1]
        if text[0] == "'":
            return body.replace("''", "'")
        return body.replace('\\"', '"').replace("\\\\", "\\")
    low = text.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def front_matter(text):
    """Return (metadata, body) for a markdown file with --- front matter."""
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    meta = loads(text[3:end]) or {}
    body = text[end + 4:].lstrip("\r\n")
    return meta, body
