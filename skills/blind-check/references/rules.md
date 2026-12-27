# BlindCheck Rules & Config Format

## JSON Config (`blind.json`)

All fields are optional string arrays:

```json
{
  "authors": ["Lin Qian", "Bo Han"],
  "affiliations": ["Northbridge Institute", "NBI Lab"],
  "grants": ["FAKE-NSFC-2026-0001"],
  "handles": ["linqian-lab"],
  "allow_urls": ["https://github.com/baseline-org/public-bench"]
}
```

## Finding Codes

| Severity | Code | What it detects |
|---|---|---|
| ERROR | `IDENTITY_LEAK` | Configured author, affiliation, grant, or handle (including comments) |
| ERROR | `CAMERA_READY_FLAG` | Active `\iclrfinalcopy`, `\cvprfinalcopy`, `\aclfinalcopy`, or `[final]`/`[preprint]` package options |
| ERROR | `AUTHOR_BLOCK_EXPOSED` | Active `\author{...}`, `\affil{...}`, `\institute{...}`, `\email{...}` without anonymous wording |
| ERROR | `ACK_OR_FUNDING_EXPOSED` | Active Acknowledgments/Funding heading or grant statement |
| ERROR | `EMAIL_EXPOSED` | Non-placeholder email address in active text |
| ERROR | `NON_ANON_REPO_URL` | Non-anonymous GitHub/GitLab/Gitee/HuggingFace link outside allowlist (WARN in `.bib`) |
| ERROR | `LOCAL_USER_PATH` | Absolute local user home directory path (`/Users/...`, `/home/...`, `C:\Users\...`) |
| WARN | `SELF_CITE_FIRST_PERSON` | First-person self-citation phrasing ("in our previous work", "我们前期工作") |
| WARN | `SUSPICIOUS_FILENAME` | File names hinting at non-anonymous/camera-ready artifacts |
| INFO | `ANONYMOUS_LINK_DETECTED` | Confirmed presence of anonymized mirror URLs (`anonymous.4open.science`, etc.) |

## Exit Codes

- `0`: no ERROR or WARN (INFO allowed)
- `1`: at least one WARN, no ERROR
- `2`: at least one ERROR, or invalid input/config

## Limitations

- Scans plain text sources only; does not inspect compiled PDF properties, embedded image pixels/EXIF, or zip archives.
- Does not verify whether an anonymized web link truly hides git author history.
- Keep unpublished manuscripts and generated reports strictly local.
