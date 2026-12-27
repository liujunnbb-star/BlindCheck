"""BlindCheck | static anonymity auditor for double-blind research submissions.

Offline, Python 3.9+ standard library only. Scans LaTeX, Markdown, BibTeX, and
supplementary text files for author blocks, camera-ready flags, explicit
identity terms, acknowledgments/funding, non-anonymous URLs/emails, local user
paths, and first-person self-citations. Writes findings.csv, report.json, and
report.html.
"""
import argparse
import csv
import io
import json
import re
import sys
from html import escape
from pathlib import Path

SEV_ORDER = {"ERROR": 0, "WARN": 1, "INFO": 2}
SKIP_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache",
    "build", "dist", "preview", "out",
}
TEXT_EXTS = {
    ".tex", ".bib", ".md", ".txt", ".rst", ".py", ".sh", ".ps1",
    ".yml", ".yaml", ".cfg", ".ini", ".toml", ".html", ".cls", ".sty",
}

ANONYMOUS_HINTS = re.compile(
    r"(?i)\b(?:anonymous|anonymized|paper\s*id|blind\s*review|under\s*review|redacted|double[- ]blind)\b|匿名|盲审"
)
FINAL_FLAG_RE = re.compile(
    r"\\(?:iclr|acl|cvpr|iccv|eccv|emnlp|aaai|icml)finalcopy\b"
    r"|\\usepackage\s*\[[^\]]*\b(?:final|preprint)\b[^\]]*\]\s*\{[^}]*(?:neurips|icml|iclr|cvpr|acl|aaai)[^}]*\}",
    re.IGNORECASE,
)
AUTHOR_CMD_RE = re.compile(
    r"\\(?:author|affil|affiliation|institute|IEEEauthorblockN|IEEEauthorblockA|email)\s*(?:\[[^\]]*\])?\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}"
)
ACK_RE = re.compile(
    r"(?i)(?:\\(?:section|subsection|paragraph)\*?\s*\{[^}]*(?:acknowledg(?:e)?ment|funding|致谢)[^}]*\}"
    r"|\b(?:acknowledg(?:e)?ments?|funded\s+by|supported\s+by|grant\s+(?:no\.?|number|#)|nsfc)\b"
    r"|国家自然科学基金|重点研发计划|致谢)"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CODE_HOST_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|huggingface\.co|gitee\.com)/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.-]+))?",
    re.IGNORECASE,
)
ANON_HOST_RE = re.compile(
    r"https?://(?:anonymous\.4open\.science|anon\.github\.com|osf\.io/[A-Za-z0-9]+\?view_only=)",
    re.IGNORECASE,
)
LOCAL_PATH_RE = re.compile(
    r"(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\)"
)
SELF_CITE_RE = re.compile(
    r"(?i)(?:\b(?:in\s+our\s+(?:previous|prior|earlier|recent)\s+(?:work|paper|study|method|approach)"
    r"|we\s+(?:previously|earlier)\s+(?:proposed|introduced|showed|developed|presented)"
    r"|as\s+shown\s+in\s+our\s+(?:previous|prior|earlier)\s+(?:work|paper)"
    r"|our\s+earlier\s+(?:work|paper|implementation))\b"
    r"|我们(?:前期|之前|先前|此前)的?(?:工作|研究|论文|方法)|笔者(?:此前|之前))"
)
SUSPICIOUS_NAME_RE = re.compile(r"(?i)(?:camera[_-]?ready|final[_-]?with[_-]?author|non[_-]?anon|deanonym)")
SAFE_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "example.test", "anonymous.org", "anon.invalid"}
PUBLIC_REPO_ORGS = {"pytorch", "tensorflow", "huggingface", "scikit-learn", "numpy", "scipy", "openai", "google", "google-research", "facebookresearch", "microsoft", "allenai"}


def issue(severity, code, path=None, line=None, excerpt="", message="", hint=""):
    return {
        "severity": severity,
        "code": code,
        "path": path,
        "line": line,
        "excerpt": excerpt,
        "message": message,
        "hint": hint,
    }


def strip_tex_comment(line):
    """Return code part before an unescaped % in LaTeX lines."""
    out = []
    escaped = False
    for ch in line:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            continue
        if ch == "%":
            break
        out.append(ch)
    return "".join(out)


def mask_excerpt(text, limit=120):
    compact = re.sub(r"\s+", " ", text.strip())
    if len(compact) > limit:
        return compact[: limit - 3] + "..."
    return compact


def load_config(path):
    if path is None:
        return {"authors": [], "affiliations": [], "grants": [], "handles": [], "allow_urls": []}
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise ValueError(f"config file not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON config {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("config JSON must be an object")
    cfg = {}
    for key in ("authors", "affiliations", "grants", "handles", "allow_urls"):
        val = data.get(key, [])
        if val is None:
            val = []
        if not isinstance(val, list):
            raise ValueError(f"config field '{key}' must be a list of strings")
        cfg[key] = [str(item).strip() for item in val if str(item).strip()]
    return cfg


def merge_list(base, raw_csv):
    items = list(base)
    if raw_csv:
        for part in raw_csv.split(","):
            val = part.strip()
            if val and val not in items:
                items.append(val)
    return items


def collect_files(target, config_path=None):
    target = Path(target)
    if not target.exists():
        raise ValueError(f"target path not found: {target}")
    cfg_resolved = Path(config_path).resolve() if config_path else None
    if target.is_file():
        return target.parent, [target]
    files = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(target).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if cfg_resolved and path.resolve() == cfg_resolved:
            continue
        if path.suffix.lower() in TEXT_EXTS:
            files.append(path)
    if not files:
        raise ValueError(f"no scannable text/LaTeX/Markdown files found under: {target}")
    return target, files


def compile_term_pattern(term):
    if re.search(r"[\u4e00-\u9fff]", term):
        return re.compile(re.escape(term), re.IGNORECASE)
    return re.compile(r"(?<![A-Za-z0-9_])" + re.escape(term) + r"(?![A-Za-z0-9_])", re.IGNORECASE)


def audit_target(target, config=None, config_path=None):
    cfg = config or {"authors": [], "affiliations": [], "grants": [], "handles": [], "allow_urls": []}
    root, files = collect_files(target, config_path=config_path)
    allow_urls = [u.lower() for u in cfg.get("allow_urls", [])]
    identity_terms = []
    for kind in ("authors", "affiliations", "grants", "handles"):
        for term in cfg.get(kind, []):
            identity_terms.append((kind, term, compile_term_pattern(term)))

    issues = []
    anon_links = 0

    for path in files:
        rel = path.relative_to(root).as_posix()
        if SUSPICIOUS_NAME_RE.search(rel):
            issues.append(issue(
                "WARN", "SUSPICIOUS_FILENAME", rel, None, rel,
                f"filename suggests non-anonymous version: {rel}",
                "Rename supplementary or manuscript files to neutral double-blind names.",
            ))
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            issues.append(issue("WARN", "READ_ERROR", rel, None, "", f"unable to read file: {exc}", "Check encoding/permissions."))
            continue

        is_tex = path.suffix.lower() in {".tex", ".cls", ".sty"}
        lines = text.splitlines()

        for lineno, raw_line in enumerate(lines, start=1):
            active = strip_tex_comment(raw_line) if is_tex else raw_line

            # 1. Explicit identity terms (scan full raw line, including comments!)
            for kind, term, pat in identity_terms:
                if pat.search(raw_line):
                    issues.append(issue(
                        "ERROR", "IDENTITY_LEAK", rel, lineno, mask_excerpt(raw_line),
                        f"matched configured {kind[:-1]} term '{term}'",
                        "Remove or anonymize author, affiliation, grant, or handle strings (including comments).",
                    ))

            # 2. Local user path (scan full raw line, including comments!)
            lp = LOCAL_PATH_RE.search(raw_line)
            if lp:
                issues.append(issue(
                    "ERROR", "LOCAL_USER_PATH", rel, lineno, mask_excerpt(raw_line),
                    f"local machine user path exposed: {lp.group(0)}",
                    "Replace absolute user home paths with relative paths.",
                ))

            # 3. Camera-ready / non-anonymous TeX flags
            if is_tex and FINAL_FLAG_RE.search(active):
                issues.append(issue(
                    "ERROR", "CAMERA_READY_FLAG", rel, lineno, mask_excerpt(active),
                    "non-anonymous or final/preprint template flag is active",
                    "Comment out final/preprint macros and switch to anonymous submission mode.",
                ))

            # 4. Author / affiliation blocks in TeX
            if is_tex:
                for match in AUTHOR_CMD_RE.finditer(active):
                    content = match.group(1).strip()
                    if content and not ANONYMOUS_HINTS.search(content):
                        issues.append(issue(
                            "ERROR", "AUTHOR_BLOCK_EXPOSED", rel, lineno, mask_excerpt(match.group(0)),
                            "TeX author/affiliation command contains non-anonymous text",
                            "Replace with 'Anonymous Author(s)' or use the venue's anonymous option.",
                        ))

            # 5. Acknowledgments / funding
            if ACK_RE.search(active):
                issues.append(issue(
                    "ERROR", "ACK_OR_FUNDING_EXPOSED", rel, lineno, mask_excerpt(active),
                    "acknowledgments or funding statement appears active",
                    "Hide acknowledgments and grant numbers until camera-ready.",
                ))

            # 6. Emails (active text)
            for em in EMAIL_RE.finditer(active):
                addr = em.group(0)
                domain = addr.split("@", 1)[1].lower()
                if domain not in SAFE_EMAIL_DOMAINS:
                    issues.append(issue(
                        "ERROR", "EMAIL_EXPOSED", rel, lineno, mask_excerpt(active),
                        f"non-placeholder email address found: {addr}",
                        "Remove personal/institutional email addresses for double-blind review.",
                    ))

            # 7. Code hosting URLs vs anonymous links
            if ANON_HOST_RE.search(active):
                anon_links += 1
            for um in CODE_HOST_URL_RE.finditer(active):
                url = um.group(0)
                org = um.group(1).lower()
                if any(url.lower().startswith(a) or a in url.lower() for a in allow_urls):
                    continue
                if org in PUBLIC_REPO_ORGS:
                    continue
                sev = "ERROR" if path.suffix.lower() != ".bib" else "WARN"
                issues.append(issue(
                    sev, "NON_ANON_REPO_URL", rel, lineno, mask_excerpt(active),
                    f"non-anonymous repository URL found: {url}",
                    "Use an anonymized mirror (e.g. anonymous.4open.science) or allowlist third-party baseline repos.",
                ))

            # 8. First-person self-citation phrasing
            if SELF_CITE_RE.search(active):
                issues.append(issue(
                    "WARN", "SELF_CITE_FIRST_PERSON", rel, lineno, mask_excerpt(active),
                    "first-person phrasing may reveal authorship of cited prior work",
                    "Rewrite in third person (e.g. 'Prior work [X] proposed...').",
                ))

    if anon_links:
        issues.append(issue(
            "INFO", "ANONYMOUS_LINK_DETECTED", None, None, "",
            f"detected {anon_links} anonymized artifact link(s)",
            "Verify the anonymized link strips commit author metadata and repo names.",
        ))

    issues.sort(key=lambda item: (SEV_ORDER[item["severity"]], item.get("path") or "", item.get("line") or 0, item["code"]))
    counts = {sev: sum(1 for item in issues if item["severity"] == sev) for sev in SEV_ORDER}
    return {
        "summary": {
            "target": Path(target).name,
            "files_scanned": len(files),
            "configured_terms": len(identity_terms),
            "errors": counts["ERROR"],
            "warnings": counts["WARN"],
            "infos": counts["INFO"],
        },
        "files": [p.relative_to(root).as_posix() for p in files],
        "issues": issues,
    }


def render_csv(report):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["severity", "code", "path", "line", "message", "excerpt", "hint"])
    for item in report["issues"]:
        writer.writerow([
            item["severity"], item["code"], item.get("path") or "", item.get("line") or "",
            item["message"], item.get("excerpt") or "", item.get("hint") or "",
        ])
    return buf.getvalue()


def render_html(report):
    def h(val):
        return escape(str(val), quote=True)

    s = report["summary"]
    head = (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>BlindCheck · Anonymity Report</title><style>"
        "*{box-sizing:border-box}body{margin:0 auto;padding:5vw 4vw;max-width:1040px;"
        "font:15px/1.55 system-ui,sans-serif;color:#1e2a2d;background:#faf8f2}"
        "header{font:bold 13px/1.2 ui-monospace,Consolas,monospace;letter-spacing:2.4px;color:#0b6158}"
        "h1{font:normal clamp(28px,5vw,44px) Georgia,serif;margin:18px 0 6px}p{color:#58686b}"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:22px 0}"
        ".card{background:#fff;border:1px solid #e2ded2;border-radius:10px;padding:14px 16px}"
        ".card b{display:block;font:700 28px/1.1 Georgia,serif;margin-bottom:4px}"
        ".card span{font:600 11px ui-monospace,Consolas,monospace;color:#6a787a}"
        ".card.ERROR b{color:#b23a2a}.card.WARN b{color:#9a6a00}section{margin:30px 0}"
        "h2{font:normal 24px Georgia,serif}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2ded2;font-size:14px}"
        "th,td{padding:9px;border-bottom:1px solid #ece8dc;text-align:left;vertical-align:top}"
        "th{background:#f1eee4;font:600 11px ui-monospace,Consolas,monospace;text-transform:uppercase;color:#526265}"
        ".badge{display:inline-block;padding:2px 7px;border-radius:999px;font:700 11px ui-monospace,Consolas,monospace}"
        ".badge.ERROR{background:#f7dfd9;color:#9c2f20}.badge.WARN{background:#f6ecd0;color:#7c5600}"
        ".badge.INFO{background:#e1ebf5;color:#275278}"
        "code{font-family:ui-monospace,Consolas,monospace;word-break:break-all}"
        ".note{background:#fff;border-left:3px solid #0b6158;padding:12px 16px;margin:18px 0;color:#4c5c5f}"
        ".table-wrap{overflow-x:auto}@media(max-width:760px){th,td{padding:7px;font-size:12px}}</style>"
        "<header>◩ &nbsp; BLIND CHECK &nbsp; / &nbsp; ANONYMITY AUDIT</header>"
        "<h1>Is this submission safe for double-blind review?</h1>"
        f"<p>Target <b>{h(s['target'])}</b> · files <b>{s['files_scanned']}</b> · "
        f"configured terms <b>{s['configured_terms']}</b></p>"
    )
    cards = (
        '<div class="cards">'
        f'<div class="card ERROR"><b>{s["errors"]}</b><span>ERROR</span></div>'
        f'<div class="card WARN"><b>{s["warnings"]}</b><span>WARN</span></div>'
        f'<div class="card"><b>{s["infos"]}</b><span>INFO</span></div>'
        f'<div class="card"><b>{s["files_scanned"]}</b><span>FILES</span></div>'
        "</div>"
    )
    rows = "".join(
        f'<tr><td><span class="badge {h(i["severity"])}">{h(i["severity"])}</span></td>'
        f'<td><code>{h(i["code"])}</code></td>'
        f'<td><code>{h(i.get("path") or "—")}{":" + str(i["line"]) if i.get("line") else ""}</code></td>'
        f'<td>{h(i["message"])}<br><code>{h(i.get("excerpt") or "")}</code></td>'
        f'<td>{h(i["hint"])}</td></tr>'
        for i in report["issues"]
    )
    table = (
        '<section><h2>Findings</h2><div class="table-wrap"><table><thead><tr>'
        "<th>Severity</th><th>Code</th><th>Location</th><th>Finding</th><th>Fix Hint</th>"
        "</tr></thead><tbody>"
        + (rows or '<tr><td colspan="5">No anonymity issues detected.</td></tr>')
        + "</tbody></table></div></section>"
    )
    tail = (
        '<div class="note">Static text audit only. It does not inspect compiled PDF metadata, '
        "embedded images/EXIF, or git history of external links; check those separately before submission. "
        "Keep private manuscripts and reports local."
        "<br><br>仅做静态文本审计；不检查已编译 PDF 元数据、图片内嵌文字/EXIF 或外链 git 历史，"
        "投稿前请另行复核。未公开稿件与报告请留在本地。</div></html>"
    )
    return head + cards + table + tail


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit_p = sub.add_parser("audit", help="audit a submission file or directory for anonymity leaks")
    audit_p.add_argument("target", type=Path, help="file or directory to scan")
    audit_p.add_argument("--config", type=Path, default=None, help="JSON file with authors/affiliations/grants/handles/allow_urls")
    audit_p.add_argument("--authors", default="", help="comma-separated author names")
    audit_p.add_argument("--affiliations", default="", help="comma-separated institution names")
    audit_p.add_argument("--grants", default="", help="comma-separated grant IDs")
    audit_p.add_argument("--handles", default="", help="comma-separated GitHub/social handles")
    audit_p.add_argument("--allow-urls", default="", help="comma-separated URL prefixes to allowlist")
    audit_p.add_argument("--out", type=Path, default=Path("out"), help="output report directory")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        cfg["authors"] = merge_list(cfg["authors"], args.authors)
        cfg["affiliations"] = merge_list(cfg["affiliations"], args.affiliations)
        cfg["grants"] = merge_list(cfg["grants"], args.grants)
        cfg["handles"] = merge_list(cfg["handles"], args.handles)
        cfg["allow_urls"] = merge_list(cfg["allow_urls"], args.allow_urls)
        report = audit_target(args.target, config=cfg, config_path=args.config)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "findings.csv").write_text(render_csv(report), encoding="utf-8")
        (args.out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        (args.out / "report.html").write_text(render_html(report), encoding="utf-8")
        s = report["summary"]
        print(f"TARGET {s['target']}  FILES {s['files_scanned']}  ERROR {s['errors']}  WARN {s['warnings']}  INFO {s['infos']}")
        for item in report["issues"]:
            loc = f"{item['path']}:{item['line']}" if item.get("path") and item.get("line") else (item.get("path") or "-")
            print(f"  {item['severity']:<5} {item['code']} {loc} — {item['message']}")
        if s["errors"]:
            return 2
        if s["warnings"]:
            return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
