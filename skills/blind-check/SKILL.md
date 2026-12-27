---
name: blind-check
description: "Audit LaTeX, Markdown, BibTeX, and supplementary files for double-blind review anonymity leaks: author blocks, camera-ready flags, configured names/affiliations/grants, acknowledgments, personal emails/repo URLs, local home paths, and first-person self-citations. Use for 双盲检查、盲审匿名化、去匿名泄漏、投稿前匿名审计、double-blind review, anonymity check, de-anonymization audit."
---

# BlindCheck

Catch identity leaks in manuscripts and supplementary files before double-blind submission.

1. Identify the submission file or folder (`.tex`, `.bib`, `.md`, supplementary scripts/READMEs) and ask the user for sensitive terms to watch (authors, affiliations, grant numbers, GitHub handles) or a JSON config.
2. Run the offline audit:

   ```sh
   python "<skill>/scripts/blind_check.py" audit "<submission-dir>" --config blind.json --out "<report-dir>"
   ```

   You can also pass `--authors`, `--affiliations`, `--grants`, `--handles`, and `--allow-urls` directly.
   Outputs: `findings.csv`, `report.json`, `report.html`.
   Exit codes: `0` no ERROR/WARN, `1` WARN only, `2` at least one ERROR or invalid input.
3. Triage ERROR findings first: `CAMERA_READY_FLAG`, `AUTHOR_BLOCK_EXPOSED`, `IDENTITY_LEAK`, `ACK_OR_FUNDING_EXPOSED`, `EMAIL_EXPOSED`, `NON_ANON_REPO_URL`, `LOCAL_USER_PATH`.
4. Review WARN findings next: `SELF_CITE_FIRST_PERSON`, `SUSPICIOUS_FILENAME`, and BibTeX repository links. Distinguish third-party baseline links (which can be allowlisted) from the authors' own code.
5. Never silently edit the manuscript or delete sections without user approval. Propose exact diffs, re-run after edits, and clearly state limitations: compiled PDF metadata, embedded figure text/EXIF, and external link git histories are outside static text scanning. Keep private drafts and reports local.

See [the check rules](references/rules.md).
