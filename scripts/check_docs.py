#!/usr/bin/env python3
"""Check the structure and local links of Kerlico's English and Chinese pages."""

import argparse
import configparser
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

MAIN = Path(__file__).resolve().parents[1]
FENCE = re.compile(r"^(`{3,})(?!`)([^\n]*)\n(.*?)^\1`*[ \t]*$", re.MULTILINE | re.DOTALL)
LINK = re.compile(r"\[[^\]\n]*\]\(([^\s)]+)\)")
EDGE = re.compile(
    r"<{1,2}-{1,2}>{1,2}|<?-{1,2}>[+-]?|[-.]+->|=+>|<?={2,}>|<\|--|\*--|o--|\.\.>|-{1,2}x|---+|-\.-+"
)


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
    if docs.is_dir():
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
    counts = {}
    for heading in re.findall(r"^#+ (.+)$", FENCE.sub("", text), re.MULTILINE):
        plain = LINK.sub(lambda m: m.group(0)[1:m.group(0).index("](")], heading)
        slug = re.sub(r"[^\w -]", "", plain.strip().lower()).replace(" ", "-")
        count = counts.get(slug, 0)
        counts[slug] = count + 1
        yield f"{slug}-{count}" if count else slug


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
        elif url.fragment:
            doc = target / "README.md" if target.is_dir() else target
            if doc.is_file() and doc.suffix == ".md":
                if unquote(url.fragment) not in anchors(doc.read_text(encoding="utf-8")):
                    yield f"{page}: unknown heading {href}"


def strip_mermaid_labels(body):
    out = []
    for raw in body.strip().splitlines():
        line = raw.strip()
        if not line or line.startswith("%%"):
            continue
        line = re.sub(r"\|[^|\n]*\|", "||", line)
        line = re.sub(r'"[^"]*"', '""', line)
        if ":" in line:
            line = line.split(":", 1)[0]
        out.append(line)
    return "\n".join(out)


def structure(text):
    """Keep examples identical while allowing translated Mermaid labels."""
    blocks = []
    for _, language, body in FENCE.findall(text):
        language = language.strip()
        if language == "mermaid":
            lines = [ln.strip() for ln in body.strip().splitlines() if ln.strip() and not ln.strip().startswith("%%")]
            # Edges may have localized labels, but the number and direction must agree.
            body = (lines[0] if lines else "", EDGE.findall(strip_mermaid_labels(body)))
        blocks.append((language, body))
    prose = FENCE.sub("", text)
    headings = re.findall(r"^(#+) (?:(\d+(?:\.\d+)*)[. ])?", prose, re.MULTILINE)
    numbered = re.findall(r"^(\d+)\. ", prose, re.MULTILINE)
    tables = []
    for match in re.findall(r"(?:^\|.*\|[ \t]*(?:\n|$))+", prose, re.M):
        rows = [ln.strip() for ln in match.strip().splitlines()]
        cols = [len(re.sub(r"`[^`\n]*`", "", row).strip("|").split("|")) for row in rows]
        tables.append((len(rows), cols))
    return {
        "headings": headings,
        "numbered items": numbered,
        "examples and diagrams": blocks,
        "table sizes": tables,
    }


def check_single(page, roots):
    if not page.is_file():
        yield f"{page}: missing page"
        return
    text = page.read_text(encoding="utf-8")
    yield from check_links(page, text, roots)
    if re.search(r"^`{3,}", FENCE.sub("", text), re.M):
        yield f"{page}: unclosed code block"


def check_pair(english, chinese, roots):
    missing = [path for path in (english, chinese) if not path.is_file()]
    for path in missing:
        yield f"{path}: missing page"
    if missing:
        return
    source, mirror = (path.read_text(encoding="utf-8") for path in (english, chinese))
    for page, text, counterpart in ((english, source, chinese), (chinese, mirror, english)):
        yield from check_links(page, text, roots)
        prose = re.sub(r"`[^`\n]+`", "", FENCE.sub("", text))
        if re.search(r"^`{3,}", prose, re.M):
            yield f"{page}: unclosed code block"
        # Accepted decision records keep their original text.
        if page == english and page.parent.name == "adr":
            continue
        links = {
            (page.parent / unquote(url.path)).resolve()
            for href in LINK.findall(prose)
            for url in (urlsplit(href),)
            if not url.scheme and not url.netloc and url.path
        }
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
            prose = FENCE.sub("", text)
            numbers = [
                m.group(1) if m else ""
                for heading in re.findall(r"^## (.+)$", prose, re.M)
                for m in (re.match(r"^(\d+)\. ", heading),)
            ]
            if numbers != [str(n) for n in range(1, 11)]:
                yield f"{page}: expected protocol sections 1 through 10"
            sections = re.split(r"^## \d+\. .+$", text, flags=re.M)
            for index, kind in [(3, "flowchart"), (5, "sequenceDiagram"), (6, "flowchart")]:
                if index >= len(sections) or not re.search(rf"^`{{3,}}mermaid[ \t]*\n{kind}\b", sections[index], re.M):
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
    singles = [root / "AGENTS.md" for root in roots.values()] + [MAIN / "docs/plans/README.md"]
    plans_dir = MAIN / "docs/plans"
    if plans_dir.is_dir():
        for plan in sorted(plans_dir.glob("*.md")):
            if plan.name != "README.md" and re.search(
                r"^- Status: (?:proposed|in progress)[ \t]*$",
                plan.read_text(encoding="utf-8"),
                re.M,
            ):
                singles.append(plan)
    errors = [error for pair in pairs for error in check_pair(*pair, roots)]
    errors.extend(error for page in singles for error in check_single(page, roots))
    for error in errors:
        print(error, file=sys.stderr)
    unit = "repository" if len(roots) == 1 else "repositories"
    print(f"Checked {len(pairs)} page pairs in {len(roots)} {unit}. Errors: {len(errors)}")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
