"""Writes the Antigravity prompt files. Works on Windows without `make`.
Usage (from project root):  python make_prompts.py
Needs the new Makefile in the same folder as this script."""
import re, pathlib
here = pathlib.Path(__file__).parent
text = (here / "Makefile").read_text(encoding="utf-8")
blocks = dict(re.findall(r"^define (P\d+)\n(.*?)^endef", text, re.S | re.M))
names = ["00-ground-rules","01-apply-patch-writes-to-repo","02-rerun-no-repeat-findings",
 "03-gradient-theme","04-dock-redesign","05-scroll-overlap-and-pagination",
 "06-declutter-hover-details","07-morph-in-out-animation","08-performance",
 "09-responsive","10-file-structure"]
out = pathlib.Path(".agents/prompts"); out.mkdir(parents=True, exist_ok=True)
for i, n in enumerate(names):
    (out / f"{n}.md").write_text(blocks[f"P{i}"].strip() + "\n", encoding="utf-8")
print(f"Wrote {len(names)} prompts to {out.resolve()}")
