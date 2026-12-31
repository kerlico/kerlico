#!/usr/bin/env python3
"""Check the structure and local links of Kerlico's English and Chinese pages."""

import argparse
import configparser
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

MAIN = Path(__file__).resolve().parents[1]
FENCE = re.compile(r"^```([^\n]*)\n(.*?)^```[ \t]*$", re.MULTILINE | re.DOTALL)
LINK = re.compile(r"\[[^\]\n]*\]\(([^\s)]+)\)")
EDGE = re.compile(r"<?-{1,2}>>?|[-.]+->|=+>")


def repositories(workspace):
    yield MAIN
    if workspace:
        modules = configparser.ConfigParser()
        modules.read(MAIN / ".gitmodules")
        for section in modules.sections():
            yield workspace / Path(modules[section]["path"]).name


def pages(repo):
    yield repo / "README.md", repo / "README.zh-CN.md"
    docs = repo / "docs"
    english = set()
    chinese = set()
    for page in docs.rglob("*.md"):
        relative = page.relative_to(docs)
        if relative.parts[0] == "zh":
            chinese.add(page.relative_to(docs / "zh"))
        elif relative.parts[0] != "plans":
            english.add(relative)
    if repo == MAIN:
        english.update(map(Path, ("README.md", "architecture.md", "optimization.md", "standards.md")))
    else:
        english.add(Path("design.md"))
    for relative in sorted(english | chinese):
        yield docs / relative, docs / "zh" / relative


def anchors(text):
    for heading in re.findall(r"^#+ (.+)$", FENCE.sub("", text), re.MULTILINE):
        yield re.sub(r"[^\w -]", "", heading.strip().lower()).replace(" ", "-")


def check_links(page, text, roots):
    """Resolve links to sibling repositories only when their checkouts are supplied."""
    prose = re.sub(r"`[^`\n]+`", "", FENCE.sub("", text))
    for href in LINK.findall(prose):
        url = urlsplit(href)
        if url.scheme or url.netloc:
            match = re.fullmatch(r"/kerlico/([^/]+)/(?:blob|tree)/main/(.+)", url.path)
            if url.netloc != "github.com" or not match or match[1] not in roots:
                continue
            target = roots[match[1]] / unquote(match[2])
        else:
            target = page.parent / unquote(url.path) if url.path else page
        if not target.exists():
            yield f"{page}: missing target {href}"
        elif url.fragment and target.suffix == ".md":
            if unquote(url.fragment) not in anchors(target.read_text(encoding="utf-8")):
                yield f"{page}: unknown heading {href}"


def structure(text):
    """Keep examples identical while allowing translated Mermaid labels."""
    blocks = []
    for language, body in FENCE.findall(text):
        if language == "mermaid":
            lines = body.strip().splitlines()
            # Edges may have localized labels, but the number and direction must agree.
            body = (lines[0] if lines else "", EDGE.findall(body))
        blocks.append((language, body))
    prose = FENCE.sub("", text)
    headings = re.findall(r"^(#+) (?:(\d+(?:\.\d+)*)[. ])?", prose, re.MULTILINE)
    numbered = re.findall(r"^(\d+)\. ", prose, re.MULTILINE)
    tables = [len(match.splitlines()) for match in re.findall(r"(?:^\|.*\|[ \t]*\n)+", prose, re.M)]
    return {
        "headings": headings,
        "numbered items": numbered,
        "examples and diagrams": blocks,
        "table sizes": tables,
    }


def check_pair(english, chinese, roots):
    missing = [path for path in (english, chinese) if not path.is_file()]
    for path in missing:
        yield f"{path}: missing page"
    if missing:
        return
    source, mirror = (path.read_text(encoding="utf-8") for path in (english, chinese))
    for page, text, counterpart in ((english, source, chinese), (chinese, mirror, english)):
        yield from check_links(page, text, roots)
        if re.search(r"^```", FENCE.sub("", text), re.M):
            yield f"{page}: unclosed code block"
        # Accepted decision records keep their original text.
        if page == english and page.parent.name == "adr":
            continue
        links = {(page.parent / href).resolve() for href in LINK.findall(FENCE.sub("", text))
                 if ":" not in href}
        if counterpart.resolve() not in links:
            yield f"{page}: missing language switch to {counterpart.name}"
    body = FENCE.sub("", mirror).splitlines()
    if not any(
        re.search(r"[\u4e00-\u9fff]", line)
        for line in body
        if not line.startswith(("#", "[English]"))
    ):
        yield f"{chinese}: no Chinese body text"
    expected, actual = structure(source), structure(mirror)
    for key, value in expected.items():
        if value != actual[key]:
            yield f"{chinese}: {key} differ from {english}"
    if english.name == "design.md":
        for page, text in ((english, source), (chinese, mirror)):
            numbers = re.findall(r"^## (\d+)\. ", text, re.M)
            if numbers != [str(n) for n in range(1, 11)]:
                yield f"{page}: expected protocol sections 1 through 10"
            sections = re.split(r"^## \d+\. .+$", text, flags=re.M)
            for index, kind in [(3, "flowchart"), (5, "sequenceDiagram"), (6, "flowchart")]:
                if index >= len(sections) or f"```mermaid\n{kind}" not in sections[index]:
                    yield f"{page}: section {index} needs a {kind}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, help="directory containing sibling protocol checkouts")
    args = parser.parse_args()
    roots = {
        "kerlico" if repo == MAIN else repo.name: repo.resolve()
        for repo in repositories(args.workspace)
    }
    pairs = [pair for root in roots.values() for pair in pages(root)]
    errors = [error for pair in pairs for error in check_pair(*pair, roots)]
    for error in errors:
        print(error, file=sys.stderr)
    unit = "repository" if len(roots) == 1 else "repositories"
    print(f"Checked {len(pairs)} page pairs in {len(roots)} {unit}. Errors: {len(errors)}")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
