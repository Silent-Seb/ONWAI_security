"""Tiny .docx to text helper shared by the extraction scripts (standard library only).

Each non-empty paragraph becomes one line "<paragraph style>\t<text>". Tables are flattened cell by cell, which is enough for the
3GPP test-data tables. Run scripts with `python3 -I` so nothing is imported from the current directory.
"""
import html
import re
import zipfile


def paragraphs(path):
    with zipfile.ZipFile(path) as z:
        xml = z.read("word/document.xml").decode("utf8")
    out = []
    for p in re.findall(r"<w:p[ >].*?</w:p>", xml, flags=re.S):
        style = re.search(r'<w:pStyle w:val="([^"]+)"', p)
        text = html.unescape("".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", p)))
        if text.strip():
            out.append((style.group(1) if style else "", text))
    return out
