# BlindCheck

**A single forgotten `\iclrfinalcopy`, local user path, or personal GitHub link can trigger an immediate double-blind desk reject.**

BlindCheck is an agent skill and offline Python static auditor that scans manuscripts (`.tex`, `.bib`, `.md`) and supplementary text files for author blocks, camera-ready template flags, configured author/affiliation/grant/handle leaks (even inside comments), acknowledgments, non-placeholder emails, non-anonymous repository URLs, local home paths, and first-person self-citations.

## Try it locally

```sh
python skills/blind-check/scripts/blind_check.py audit demo --config demo/blind.json --out demo/preview
```

The synthetic demo (`demo/paper.tex`, `demo/refs.bib`, `demo/supplement/README.md`) deliberately plants active final flags, an exposed author/email block, acknowledgments with a synthetic grant ID, a personal repo URL, Unix/Windows home paths, and first-person self-citation phrasing. It reports **14 ERROR, 2 WARN, 1 INFO** and exits with code `2`. Outputs: `findings.csv`, `report.json`, `report.html`.

## Use with an agent

Copy `skills/blind-check` into `$CODEX_HOME/skills`, `~/.codex/skills`, or `.claude/skills`. Then:

> Use $blind-check to audit this double-blind submission folder with my author/affiliation/grant list. Do not edit files without my approval.

## Scope and limitations

- Offline, Python 3.9+ standard library only; never executes code in the target directory.
- Static text check only: does not inspect compiled PDF metadata, embedded text/EXIF inside figures, or git author history of external links.
- Keep unpublished manuscripts and generated reports local.

## License

MIT. The demo uses entirely synthetic names, institutions, and grant IDs.
