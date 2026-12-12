"""Read questions and previews of skill files from bounded input. Never follow document relationships."""
import csv
import io
import json
import re
import stat
import sys
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

MAX = 16 * 1024 * 1024


def read_xml(z, name):
    meta = z.getinfo(name)
    if meta.file_size > MAX or meta.flag_bits & 1:
        raise ValueError("oversize or encrypted")
    with z.open(meta) as part:
        raw = part.read(MAX + 1)
    if len(raw) > MAX or b"\0" in raw or re.search(br"<!\s*(?:DOCTYPE|ENTITY)", raw, re.I):
        raise ValueError("unsafe XML")
    return ET.fromstring(raw)


def paragraph(p):
    return "".join((n.text or "") if n.tag.endswith("}t")
                   else "\t" if n.tag.endswith("}tab") else "\n" if n.tag.endswith("}br") else ""
                   for n in p.iter()).strip()


def word(z):
    doc = read_xml(z, "word/document.xml")
    body = doc.find("{*}body")
    rows = []
    for node in body:
        if node.tag.endswith("}p"):
            text = paragraph(node)
            if text:
                rows.append([text])
        elif node.tag.endswith("}tbl"):
            for row in node.findall("{*}tr"):
                cells = ["\n".join(filter(None, (paragraph(p) for p in cell.findall(".//{*}p"))))
                         for cell in row.findall("{*}tc")]
                if any(cells):
                    rows.append(cells)
    return rows


def sheet(z):
    strings = []
    if "xl/sharedStrings.xml" in z.namelist():
        strings = [paragraph(si) for si in read_xml(z, "xl/sharedStrings.xml").findall("{*}si")]
    rows = []
    for row in read_xml(z, "xl/worksheets/sheet1.xml").findall(".//{*}row"):
        out = {}
        for c in row.findall("{*}c"):
            col = re.match("[A-Z]+", c.get("r", "")).group(0)
            if len(col) != 1 or c.find("{*}f") is not None:
                continue
            v = c.findtext("{*}v") or ""
            if c.get("t") == "s":
                v = strings[int(v)] if v.isdecimal() and int(v) < len(strings) else ""
            elif c.get("t") == "inlineStr":
                v = paragraph(c)
            out[ord(col)-65] = v.strip()
        if any(out.values()):
            rows.append([out.get(i, "") for i in range(max(out)+1)])
    return rows


def skill_bundle(data):
    """Read only bounded, plain UTF-8 Markdown. Never materialize a ZIP member."""
    if len(data) > 8 * 1024 * 1024 or data[:4] not in (b"PK\x03\x04", b"PK\x05\x06"):
        raise ValueError("zip size or header")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if len(z.infolist()) > 8192:
            raise ValueError("member count")
        seen, files, skipped, size = set(), [], 0, 0
        for row in z.infolist():
            path = row.orig_filename
            directory = row.is_dir()
            name = path[:-1] if directory else path
            parts = name.split("/")
            key = unicodedata.normalize("NFC", name).casefold()
            if (len(path) > 1024 or len(parts) > 64 or key in seen or
                    re.search(r'[\\:*?"<>|\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]', path) or
                    any(not p or len(p) > 255 or p.endswith((" ", ".")) or
                        re.match(r"(?i)^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", p) for p in parts)):
                raise ValueError("unsafe or repeated path")
            seen.add(key)
            mode = stat.S_IFMT(row.external_attr >> 16)
            if (row.flag_bits & 0x41 or mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    or row.external_attr & 0x400 or row.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                raise ValueError("special file, encrypted or unsupported")
            if directory:
                continue
            if (any(p.startswith(".") or p.casefold() in ("__macosx", "node_modules") for p in parts) or
                    not re.search(r"(?:^|\.)skill\.md$", parts[-1], re.I)):
                skipped += 1
                continue
            size += row.file_size
            if len(files) >= 256 or row.file_size > 81920 or size > 4 * 1024 * 1024:
                raise ValueError("skill limit")
            with z.open(row) as stream:
                body = stream.read(81921)
            if len(body) != row.file_size or b"\x00" in body:
                raise ValueError("invalid text")
            files.append({"path": path, "text": body.decode("utf-8-sig")})
    return {"files": files, "skipped": skipped}


def main(kind):
    data = sys.stdin.buffer.read(MAX + 1)
    if len(data) > MAX:
        raise ValueError("oversize input")
    if kind == "skills":
        result = json.dumps(skill_bundle(data), ensure_ascii=False).encode("utf-8")
        if len(result) > 10 * 1024 * 1024:
            raise ValueError("output too large")
        sys.stdout.buffer.write(result)
        return
    if kind in ("csv", "tsv"):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("gb18030")
        rows = []
        for row in csv.reader(io.StringIO(text, newline=""), delimiter="," if kind == "csv" else "\t"):
            if len(row) > 128 or len(rows) > 10000:
                raise ValueError("too many cells")
            rows.append(row)
    else:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            if len(names) > 4096 or len(names) != len(set(names)):
                raise ValueError("unexpected OOXML package")
            rows = word(z) if kind == "docx" else sheet(z)
    result = json.dumps(rows, ensure_ascii=False).encode("utf-8")
    if len(result) > 3 * 1024 * 1024 or len(rows) > 40000:
        raise ValueError("too many questions")
    sys.stdout.buffer.write(result)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception:
        sys.exit(2)
