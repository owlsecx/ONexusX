from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re
import xml.etree.ElementTree as ET

# ═══════════════════════════════════════════════════════════════
# Parsers (Java properties, XML, nginx)
# ═══════════════════════════════════════════════════════════════


class ParseError(Exception):
    pass

def parse_properties(text: str) -> Tuple[Dict[str, str], Dict[str, int], List[Tuple[str, int]]]:
    """Java .properties parser — comments (# !), key=value / key:value / key value,
    backslash continuation lines. Returns (values, line_numbers, duplicates)."""
    vals: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    raw = text.splitlines()
    i = 0
    while i < len(raw):
        lineno = i + 1
        ln = raw[i].lstrip()
        i += 1
        if not ln or ln[0] in "#!":
            continue
        while ln.endswith("\\") and not ln.endswith("\\\\") and i < len(raw):
            ln = ln[:-1] + raw[i].lstrip()
            i += 1
        m = re.match(r"((?:[^=:\s\\]|\\.)+)\s*[=:\s]\s*(.*)$", ln)
        if not m:
            k, v = ln.strip(), ""
        else:
            k, v = m.group(1), m.group(2).rstrip()
        k = k.replace("\\:", ":").replace("\\=", "=")
        v = v.replace("\\:", ":").replace("\\=", "=").replace("\\#", "#")
        if k in vals:
            dups.append((k, lineno))
        vals[k] = v
        lines[k] = lineno
    return vals, lines, dups

def xml_to_obj(el: ET.Element) -> Any:
    """Convert an ElementTree element to a JSON-like structure (repeated tags → lists)."""
    children = list(el)
    if not children and not el.attrib:
        return (el.text or "").strip()
    out: Dict[str, Any] = dict(el.attrib)
    counts: Dict[str, int] = {}
    for ch in children:
        tag = str(ch.tag).split("}")[-1]
        counts[tag] = counts.get(tag, 0) + 1
    for ch in children:
        tag = str(ch.tag).split("}")[-1]
        val = xml_to_obj(ch)
        if counts[tag] > 1:
            out.setdefault(tag, []).append(val)
        else:
            out[tag] = val
    txt = (el.text or "").strip()
    if txt and not children:
        out["#text"] = txt
    return out

def parse_xml(text: str) -> ET.Element:
    if re.search(r"<!ENTITY", text, re.I):
        raise ParseError("XML entity declarations refused (XXE-safe parser)")
    cleaned = re.sub(r"<!DOCTYPE[^>]*>", "", text, flags=re.I | re.S)
    try:
        return ET.fromstring(cleaned)
    except ET.ParseError as e:
        raise ParseError(str(e))

def parse_nginx(text: str) -> List[Dict[str, Any]]:
    """Tiny nginx config parser → nested directive list."""
    tokens: List[Tuple[str, int]] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1; i += 1; continue
        if c.isspace():
            i += 1; continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in "{};":
            tokens.append((c, line)); i += 1; continue
        if c in "\"'":
            q = c; j = i + 1; buf = []
            while j < n and text[j] != q:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1]); j += 2; continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j]); j += 1
            tokens.append(("".join(buf), line)); i = j + 1; continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in "{};":
            j += 1
        tokens.append((text[i:j], line)); i = j

    pos = 0

    def block() -> List[Dict[str, Any]]:
        nonlocal pos
        out: List[Dict[str, Any]] = []
        cur: List[str] = []
        cur_line = 0
        while pos < len(tokens):
            tok, ln = tokens[pos]
            pos += 1
            if tok == ";":
                if cur:
                    out.append({"name": cur[0], "args": cur[1:], "line": cur_line, "block": None})
                cur = []
            elif tok == "{":
                d = {"name": cur[0] if cur else "", "args": cur[1:], "line": cur_line, "block": None}
                d["block"] = block()
                out.append(d)
                cur = []
            elif tok == "}":
                return out
            else:
                if not cur:
                    cur_line = ln
                cur.append(tok)
        return out

    return block()

def ngx_find(dirs: List[Dict[str, Any]], name: str) -> List[Dict[str, Any]]:
    return [d for d in dirs if d["name"] == name]

def ngx_walk(dirs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for d in dirs:
        out.append(d)
        if d.get("block"):
            out.extend(ngx_walk(d["block"]))
    return out
