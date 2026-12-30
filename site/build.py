"""Builds the website into _site: python site/build.py [owner/repository]"""

import json
import os
import random
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE.parent / "_site"
PATHS = {"en": "", "vi": "vi/", "zh": "zh/"}


def block_map():
    """The picture of a disk's blocks: runs of used ones between free ones, the same on every build."""
    rng, cells, used = random.Random(4), [], True
    while len(cells) < 24 * 14:
        cells += [used] * (rng.randint(5, 26) if used else rng.randint(1, 9))
        used = not used
    rects = "".join(
        f'<rect{" class=u" if u else ""} x="{i % 24 * 20}" y="{i // 24 * 20}" width="16" height="16" rx="2" style="--i:{i}"/>'
        for i, u in enumerate(cells[: 24 * 14])
    )
    return f'<svg viewBox="0 0 476 276" aria-hidden="true">{rects}</svg>'


def main():
    repository = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("GITHUB_REPOSITORY", "owner/RuShido")
    owner, name = repository.split("/")
    texts = json.loads((HERE / "texts.json").read_text("utf-8"))
    template = (HERE / "template.html").read_text("utf-8")
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.copytree(HERE / "img", OUT / "img")
    shutil.copy(HERE / "style.css", OUT)
    for code, path in PATHS.items():
        t = dict(texts[code])
        t["rows"] = "\n".join(f"        <tr><th scope=\"row\">{a}</th><td><b>{b}</b> <span>{c}</span></td></tr>" for a, b, c in t["rows"])
        t["steps"] = "\n".join(f"      <li>{s}</li>" for s in t["steps"])
        t |= {f"at_{c}": ' aria-current="page"' if c == code else "" for c in PATHS}
        t |= {
            "code": code,
            "path": path,
            "root": "../" if path else "./",
            "map": block_map(),
            "repo": f"https://github.com/{repository}",
            "url": f"https://{owner.lower()}.github.io/{name}/",
        }
        page = template
        for _ in range(2):  # texts may hold {{repo}} too
            for key, value in t.items():
                page = page.replace("{{" + key + "}}", value)
        if "{{" in page:
            sys.exit(f"{code}: no text for {page[page.index('{{'):][:40]}")
        (OUT / path).mkdir(exist_ok=True)
        (OUT / path / "index.html").write_text(page, "utf-8", newline="\n")


main()
