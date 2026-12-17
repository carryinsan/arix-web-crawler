"""Deterministic inverse decoder matching `arix-decode` DB-TLGC v2 (`@ARIX2` / `@ARIX4` / `@ARIX7` / raw passthrough)."""

from __future__ import annotations

import json
from typing import Dict, List, Tuple

_DOC_BOUNDARY = "\n\n===ARIX_DOC_BOUNDARY===\n\n"
_MAX_DECODE_OUTPUT_BYTES = 64 * 1024 * 1024
_MAX_ALIAS_NESTING_DEPTH = 2
_MAX_DICT_ENTRIES = 64


class ArixDecodeError(ValueError):
    """Raised when a framed @ARIX2, @ARIX4, or @ARIX7 payload is malformed."""


def _unescape_tlgc_dict_val(val: str, sigil: str) -> str:
    out: List[str] = []
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == sigil:
            i += 1
            if i >= n:
                raise ArixDecodeError("TRUNCATED_DICT_ESCAPE")
            nxt = val[i]
            if nxt == "p":
                out.append("|")
            elif nxt == "c":
                out.append("}")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "s":
                out.append(sigil)
            else:
                out.append(sigil)
                out.append(nxt)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _replace_sigil_safe(text: str, frm: str, to: str, sigil: str, escaped_sigil: bool) -> str:
    if frm not in text:
        return text
    if not escaped_sigil:
        return text.replace(frm, to)
    doubled = sigil + sigil
    out: List[str] = []
    pos = 0
    n = len(text)
    flen = len(frm)
    while pos < n:
        if text.startswith(doubled, pos):
            out.append(doubled)
            pos += len(doubled)
            continue
        if text.startswith(frm, pos):
            out.append(to)
            pos += flen
            continue
        out.append(text[pos])
        pos += 1
    return "".join(out)


def _unfold_columnar_tuples(text: str, sigil: str, escaped_sigil: bool) -> str:
    prefix_c = f"{sigil}TUPLE("
    prefix_p = f"{sigil}PTUPLE("
    if prefix_c not in text and prefix_p not in text:
        return text
    doubled = sigil + sigil
    out: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        if escaped_sigil and text.startswith(doubled, pos):
            out.append(doubled)
            pos += len(doubled)
            continue
        is_pretty = False
        plen = 0
        if text.startswith(prefix_c, pos):
            plen = len(prefix_c)
        elif text.startswith(prefix_p, pos):
            plen = len(prefix_p)
            is_pretty = True
        if plen:
            after_start = pos + plen
            close_keys = text.find(")[", after_start)
            if close_keys == -1:
                raise ArixDecodeError("MALFORMED_TUPLE_KEYS")
            keys = text[after_start:close_keys].split(",")
            vals_start = close_keys + 2
            close_vals = text.find("]", vals_start)
            if close_vals == -1:
                raise ArixDecodeError("UNTERMINATED_TUPLE_BODY")
            body = text[vals_start:close_vals]
            rows_json: List[str] = []
            for row in body.split(";"):
                vals = row.split("|")
                if len(vals) != len(keys):
                    raise ArixDecodeError("TUPLE_ARITY_MISMATCH")
                fields = [f"{json.dumps(k)}:{v}" for k, v in zip(keys, vals)]
                rows_json.append("{" + ",".join(fields) + "}")
            rebuilt = "[" + ",".join(rows_json) + "]"
            if is_pretty:
                rebuilt = json.dumps(json.loads(rebuilt), indent=2)
            out.append(rebuilt)
            pos = close_vals + 1
            continue
        out.append(text[pos])
        pos += 1
    return "".join(out)


def _unfold_markdown_table_padding(text: str, sigil: str, escaped_sigil: bool) -> str:
    marker = f"{sigil}W["
    if marker not in text:
        return text
    doubled = sigil + sigil
    out: List[str] = []
    for line in text.splitlines(keepends=True):
        has_nl = line.endswith("\n")
        core_line = line[:-1] if has_nl else line
        is_escaped_literal = escaped_sigil and core_line.startswith(doubled)
        if not is_escaped_literal and core_line.startswith(marker):
            rest = core_line[len(marker):]
            close_bracket = rest.find("]|")
            if close_bracket == -1:
                raise ArixDecodeError("MALFORMED_TABLE_WIDTH_HEADER")
            spec = rest[:close_bracket]
            table_part = rest[close_bracket + 1:]
            if not (table_part.startswith("|") and table_part.endswith("|")):
                raise ArixDecodeError("MALFORMED_TABLE_ROW")
            cells = table_part[1:-1].split("|")
            specs = spec.split(";")
            if len(cells) != len(specs):
                raise ArixDecodeError("TABLE_WIDTH_COUNT_MISMATCH")
            rebuilt_parts = ["|"]
            for cell, sp in zip(cells, specs):
                parts = sp.split(",")
                if len(parts) != 2:
                    raise ArixDecodeError("BAD_TABLE_PAD_SPEC")
                left_pad, right_pad = int(parts[0]), int(parts[1])
                rebuilt_parts.append((" " * left_pad) + cell + (" " * right_pad) + "|")
            if has_nl:
                rebuilt_parts.append("\n")
            out.append("".join(rebuilt_parts))
        else:
            out.append(line)
    return "".join(out)


def _unfold_self_links(text: str, sigil: str, escaped_sigil: bool) -> str:
    prefix = f"{sigil}u("
    if prefix not in text:
        return text
    doubled = sigil + sigil
    out: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        if escaped_sigil and text.startswith(doubled, pos):
            out.append(doubled)
            pos += len(doubled)
            continue
        if text.startswith(prefix, pos):
            start = pos + len(prefix)
            close = text.find(")", start)
            if close == -1:
                raise ArixDecodeError("UNTERMINATED_SELF_LINK")
            url = text[start:close]
            out.append(f"[{url}]({url})")
            pos = close + 1
            continue
        out.append(text[pos])
        pos += 1
    return "".join(out)


def _decode_tlgc_v2(payload: str, magic: str) -> str:
    """Decode `@ARIX2[...]` or `@ARIX4[...]` DB-TLGC payloads."""
    if payload.startswith(f"{magic}B]\n"):
        rest = payload[len(f"{magic}B]\n"):]
        docs: List[str] = []
        while rest:
            colon = rest.find(":")
            if colon == -1:
                raise ArixDecodeError("MALFORMED_BATCH_LEN")
            try:
                byte_len = int(rest[:colon])
            except ValueError as exc:
                raise ArixDecodeError("INVALID_BATCH_LEN") from exc
            after_colon = rest[colon + 1:]
            raw_bytes = after_colon.encode("utf-8")
            if len(raw_bytes) < byte_len:
                raise ArixDecodeError("TRUNCATED_BATCH_CHUNK")
            chunk = raw_bytes[:byte_len].decode("utf-8")
            docs.append(decode(chunk))
            tail = raw_bytes[byte_len:].decode("utf-8")
            rest = tail[1:] if tail.startswith("\n") else tail
        return _DOC_BOUNDARY.join(docs)

    if payload.startswith(f"{magic}R]\r\n"):
        return payload[len(f"{magic}R]\r\n"):]
    if payload.startswith(f"{magic}R]\n"):
        return payload[len(f"{magic}R]\n"):]

    rest = payload[len(magic):]
    close_hdr = rest.find("]")
    if close_hdr == -1:
        raise ArixDecodeError("MALFORMED_HEADER_CLOSE")
    hdr_inner = rest[:close_hdr]
    after_header = rest[close_hdr + 1:]

    if "," in hdr_inner:
        parts = hdr_inner.split(",", 1)
        if len(parts[0]) != 1 or parts[1] not in ("0", "1"):
            raise ArixDecodeError("INVALID_HEADER_FORMAT")
        sigil = parts[0]
        escaped_sigil = parts[1] == "1"
    elif len(hdr_inner) == 1:
        sigil = hdr_inner
        escaped_sigil = False
    elif len(hdr_inner) == 2 and hdr_inner[1] == "E":
        sigil = hdr_inner[0]
        escaped_sigil = True
    else:
        raise ArixDecodeError("INVALID_HEADER_FORMAT")

    # Handle optional newline before @DICT{...} (JS gateway) or inline @DICT{...} (Rust engine)
    if after_header.startswith("\n@DICT{"):
        after_header = after_header[1:]

    dict_entries: List[Tuple[str, str]] = []
    if after_header.startswith("@DICT{"):
        after_dict = after_header[len("@DICT{"):]
        nl_pos = after_dict.find("}\n")
        if nl_pos == -1:
            raise ArixDecodeError("UNTERMINATED_DICT_BLOCK")
        dict_raw = after_dict[:nl_pos]
        body = after_dict[nl_pos + 2:]
        if dict_raw:
            for item in dict_raw.split("|"):
                eq = item.find(":=")
                if eq == -1:
                    raise ArixDecodeError("MALFORMED_DICT_ENTRY")
                sym = item[:eq]
                val = _unescape_tlgc_dict_val(item[eq + 2:], sigil)
                dict_entries.append((sym, val))
    elif after_header.startswith("\n"):
        body = after_header[1:]
    else:
        raise ArixDecodeError("MISSING_HEADER_NEWLINE")

    text = _unfold_columnar_tuples(body, sigil, escaped_sigil)
    for sym, val in reversed(dict_entries):
        text = _replace_sigil_safe(text, sym, val, sigil, escaped_sigil)
    text = _unfold_markdown_table_padding(text, sigil, escaped_sigil)
    text = _unfold_self_links(text, sigil, escaped_sigil)

    if escaped_sigil:
        unescaped: List[str] = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == sigil:
                if i + 1 >= n or text[i + 1] != sigil:
                    raise ArixDecodeError("INVALID_ESCAPED_SIGIL_PAIR")
                unescaped.append(sigil)
                i += 2
            else:
                unescaped.append(ch)
                i += 1
        text = "".join(unescaped)

    return text


def _unescape_arix7_dict_val(s: str) -> str:
    out: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            i += 1
            if i >= n:
                raise ArixDecodeError("invalid dict escape sequence")
            nxt = s[i]
            mapping = {"\\": "\\", "s": ";", "c": "}", "n": "\n", "r": "\r"}
            if nxt not in mapping:
                raise ArixDecodeError("invalid dict escape sequence")
            out.append(mapping[nxt])
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _unescape_arix7_tuple_field(s: str) -> str:
    out: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            i += 1
            if i >= n:
                raise ArixDecodeError("invalid tuple escape sequence")
            nxt = s[i]
            mapping = {"\\": "\\", "p": "|", "s": ";", "b": "]", "n": "\n", "r": "\r"}
            if nxt not in mapping:
                raise ArixDecodeError("invalid tuple escape sequence")
            out.append(mapping[nxt])
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _expand_arix7_dict_entry(
    val: str, sigil: str, raw_dict: Dict[str, str], depth: int = 0
) -> str:
    if depth > _MAX_ALIAS_NESTING_DEPTH:
        raise ArixDecodeError("dictionary alias nesting depth exceeded limit")
    if sigil not in val:
        return val
    out: List[str] = []
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == sigil:
            i += 1
            if i >= n:
                raise ArixDecodeError("dangling sigil in dictionary value")
            k = val[i]
            if k == sigil:
                out.append(sigil)
            elif k in raw_dict:
                out.append(_expand_arix7_dict_entry(raw_dict[k], sigil, raw_dict, depth + 1))
            else:
                raise ArixDecodeError(f"unknown nested dict key: {k}")
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _decode_arix7_json_tuple(spec: str) -> str:
    sections = spec.split(";", 2)
    if len(sections) != 3:
        raise ArixDecodeError("malformed σJ tuple sections")
    meta_sec, keys_sec, rows_sec = sections
    meta_parts = meta_sec.split("|")
    if len(meta_parts) != 5:
        raise ArixDecodeError("malformed σJ meta section")
    ws0 = _unescape_arix7_tuple_field(meta_parts[0])
    close_ws = _unescape_arix7_tuple_field(meta_parts[1])
    open_ws = _unescape_arix7_tuple_field(meta_parts[2])
    obj_sep = _unescape_arix7_tuple_field(meta_parts[3])
    fseps_joined = _unescape_arix7_tuple_field(meta_parts[4])
    fseps = [_unescape_arix7_tuple_field(p) for p in fseps_joined.split("\x1f")] if fseps_joined else []

    keys: List[Tuple[str, str]] = []
    for kp in keys_sec.split("|"):
        if "\x1e" not in kp:
            raise ArixDecodeError("malformed σJ key specification")
        k_esc, pw_esc = kp.split("\x1e", 1)
        keys.append((_unescape_arix7_tuple_field(k_esc), _unescape_arix7_tuple_field(pw_esc)))

    out: List[str] = ["[", ws0]
    for r_idx, row in enumerate(rows_sec.split(";")):
        if r_idx > 0:
            out.append(obj_sep)
        out.append("{")
        out.append(open_ws)
        vals = row.split("|")
        if len(vals) != len(keys):
            raise ArixDecodeError("σJ row column count mismatch")
        for c_idx, val_esc in enumerate(vals):
            if c_idx > 0:
                out.append(fseps[c_idx - 1])
            out.append(keys[c_idx][0])
            out.append(_unescape_arix7_tuple_field(val_esc))
            out.append(keys[c_idx][1])
        out.append("}")
    out.append(close_ws)
    out.append("]")
    return "".join(out)


def _decode_arix7(payload: str) -> str:
    nl = payload.find("\n")
    if nl == -1:
        raise ArixDecodeError("malformed ARIX7 header: missing newline")
    header_line = payload[:nl]
    if not header_line.endswith("]"):
        raise ArixDecodeError("malformed ARIX7 header: missing closing bracket")
    inner = header_line[len("@ARIX7["):-1]

    sigil = ""
    is_raw_frame = False
    for part in inner.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k == "v" and v != "1":
            raise ArixDecodeError(f"unsupported ARIX7 version: {v}")
        elif k == "raw" and v == "1":
            is_raw_frame = True
        elif k == "sig":
            if len(v) != 1:
                raise ArixDecodeError("invalid sigil in ARIX7 header")
            sigil = v

    rest = payload[nl + 1:]
    if is_raw_frame:
        return rest
    if not sigil:
        raise ArixDecodeError("missing sigil in ARIX7 header")

    raw_dict: Dict[str, str] = {}
    if rest.startswith("@DICT{"):
        after_prefix = rest[len("@DICT{"):]
        dict_nl = after_prefix.find("}\n")
        if dict_nl == -1:
            raise ArixDecodeError("malformed @DICT block: missing closing brace")
        dict_body = after_prefix[:dict_nl]
        if dict_body:
            for entry in dict_body.split(";"):
                if len(raw_dict) >= _MAX_DICT_ENTRIES:
                    raise ArixDecodeError("@DICT entry count exceeded limit")
                if ":=" not in entry:
                    raise ArixDecodeError("malformed @DICT entry")
                k_str, v_esc = entry.split(":=", 1)
                if len(k_str) != 1:
                    raise ArixDecodeError("multi-char @DICT key")
                if k_str in ("I", "J", "W", "u") or k_str == sigil:
                    raise ArixDecodeError(f"reserved directive char not allowed as @DICT key: {k_str}")
                raw_dict[k_str] = _unescape_arix7_dict_val(v_esc)
        rest = after_prefix[dict_nl + 2:]

    resolved_dict: Dict[str, str] = {
        k: _expand_arix7_dict_entry(v, sigil, raw_dict, 0) for k, v in raw_dict.items()
    }

    out: List[str] = []
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch != sigil:
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            raise ArixDecodeError("dangling escape sigil at end of payload")
        op = rest[i]
        i += 1
        if op == sigil:
            out.append(sigil)
        elif op == "u":
            if i >= n or rest[i] != "(":
                raise ArixDecodeError("malformed σu directive: missing '('")
            i += 1
            end = rest.find(")", i)
            if end == -1:
                raise ArixDecodeError("malformed σu directive: missing ')'")
            url = rest[i:end]
            out.append(f"[{url}]({url})")
            i = end + 1
        elif op in ("I", "W"):
            colon = rest.find(":", i)
            if colon == -1:
                raise ArixDecodeError("malformed σI directive: missing ':'")
            count = int(rest[i:colon])
            if count > 4096:
                raise ArixDecodeError("σI indentation count exceeds safety cap")
            out.append(" " * count)
            i = colon + 1
        elif op == "J":
            if i >= n or rest[i] != "[":
                raise ArixDecodeError("malformed σJ directive: missing '['")
            i += 1
            end = rest.find("]", i)
            if end == -1:
                raise ArixDecodeError("malformed σJ directive: missing ']'")
            out.append(_decode_arix7_json_tuple(rest[i:end]))
            i = end + 1
        elif op in resolved_dict:
            out.append(resolved_dict[op])
        else:
            raise ArixDecodeError(f"unknown ARIX7 directive or missing dict key: {op}")

    result = "".join(out)
    if len(result.encode("utf-8")) > _MAX_DECODE_OUTPUT_BYTES:
        raise ArixDecodeError("decode output exceeded 64 MB safety cap")
    return result


def decode(payload: str) -> str:
    """Deterministically decode Arix compressed payloads (`@ARIX2`, `@ARIX4`, `@ARIX7`) or pass raw text through."""
    if not payload:
        return ""
    if payload.startswith("@ARIX7["):
        return _decode_arix7(payload)
    if payload.startswith("@ARIX4["):
        return _decode_tlgc_v2(payload, "@ARIX4[")
    if payload.startswith("@ARIX2["):
        return _decode_tlgc_v2(payload, "@ARIX2[")
    return payload
