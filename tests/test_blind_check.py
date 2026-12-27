"""Tests for the BlindCheck double-blind anonymity auditor."""
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "blind-check" / "scripts" / "blind_check.py"
spec = importlib.util.spec_from_file_location("blind_check", SCRIPT)
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)


def run(args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = bc.main(args)
    return code, out.getvalue(), err.getvalue()


def write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


class BlindCheckTests(unittest.TestCase):
    def test_clean_anonymous_submission_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "paper.tex", (
                "\\documentclass{article}\n"
                "% \\iclrfinalcopy\n"
                "\\author{Anonymous Author(s)}\n"
                "\\begin{document}\n"
                "Prior work \\cite{ref2025} studied routing. "
                "Artifact: https://anonymous.4open.science/r/demo-1234.\n"
                "Contact: anon@example.test\n"
                "\\end{document}\n"
            ))
            out = root / "out"
            code, stdout, _ = run(["audit", str(root), "--out", str(out)])
            self.assertEqual(code, 0, stdout)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["errors"], 0)
            self.assertEqual(report["summary"]["warnings"], 0)
            self.assertEqual(report["summary"]["infos"], 1)

    def test_detects_camera_ready_and_author_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "main.tex", "\\iclrfinalcopy\n\\author{Jane Doe \\\\ Alpha Univ}\n")
            report = bc.audit_target(root)
            codes = {i["code"] for i in report["issues"]}
            self.assertIn("CAMERA_READY_FLAG", codes)
            self.assertIn("AUTHOR_BLOCK_EXPOSED", codes)

    def test_commented_tex_flag_and_ack_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "main.tex", "% \\cvprfinalcopy\n% \\section*{Acknowledgments}\n\\author{Anonymous}\n")
            report = bc.audit_target(root)
            self.assertEqual(report["summary"]["errors"], 0)

    def test_identity_terms_caught_even_in_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "main.tex", "% Draft by Lin Qian at Northbridge Lab\n\\author{Anonymous}\n")
            cfg = {"authors": ["Lin Qian"], "affiliations": ["Northbridge Lab"], "grants": [], "handles": [], "allow_urls": []}
            report = bc.audit_target(root, config=cfg)
            leaks = [i for i in report["issues"] if i["code"] == "IDENTITY_LEAK"]
            self.assertEqual(len(leaks), 2)

    def test_acknowledgments_and_funding_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "main.tex", "\\section*{Acknowledgements}\nSupported by Grant No. 12345.\n")
            report = bc.audit_target(root)
            acks = [i for i in report["issues"] if i["code"] == "ACK_OR_FUNDING_EXPOSED"]
            self.assertGreaterEqual(len(acks), 2)

    def test_email_and_placeholder_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "a.md", "Real: alice@univ.edu\nSafe: demo@example.test\n")
            report = bc.audit_target(root)
            emails = [i for i in report["issues"] if i["code"] == "EMAIL_EXPOSED"]
            self.assertEqual(len(emails), 1)
            self.assertIn("alice@univ.edu", emails[0]["message"])

    def test_repo_url_allowlist_and_public_orgs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "a.md", (
                "Public: https://github.com/pytorch/pytorch\n"
                "Allowed: https://github.com/custom-bench/suite\n"
                "Leaked: https://github.com/my-private-lab/paper-code\n"
            ))
            cfg = {"authors": [], "affiliations": [], "grants": [], "handles": [],
                   "allow_urls": ["https://github.com/custom-bench/suite"]}
            report = bc.audit_target(root, config=cfg)
            urls = [i for i in report["issues"] if i["code"] == "NON_ANON_REPO_URL"]
            self.assertEqual(len(urls), 1)
            self.assertIn("my-private-lab", urls[0]["message"])

    def test_local_user_paths_unix_and_windows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "a.py", 'P1 = "/home/alex/exp"\nP2 = r"C:\\Users\\alex\\exp"\n')
            report = bc.audit_target(root)
            paths = [i for i in report["issues"] if i["code"] == "LOCAL_USER_PATH"]
            self.assertEqual(len(paths), 2)

    def test_self_citation_warning_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "paper.tex", "As shown in our previous work \\cite{x}, latency drops.\n")
            code, stdout, _ = run(["audit", str(root), "--out", str(root / "out")])
            self.assertEqual(code, 1, stdout)
            report = json.loads((root / "out" / "report.json").read_text(encoding="utf-8"))
            self.assertEqual([i["code"] for i in report["issues"]], ["SELF_CITE_FIRST_PERSON"])

    def test_chinese_self_citation_and_funding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "paper.md", "基于我们前期工作，本研究获得国家自然科学基金资助。\n")
            report = bc.audit_target(root)
            codes = {i["code"] for i in report["issues"]}
            self.assertIn("SELF_CITE_FIRST_PERSON", codes)
            self.assertIn("ACK_OR_FUNDING_EXPOSED", codes)

    def test_suspicious_filename_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "camera_ready_notes.md", "Clean anonymous content.\n")
            report = bc.audit_target(root)
            self.assertIn("SUSPICIOUS_FILENAME", [i["code"] for i in report["issues"]])

    def test_html_and_csv_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "a.md", "<script>alert(1)</script> alice@univ.edu\n")
            report = bc.audit_target(root)
            html = bc.render_html(report)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            csv_text = bc.render_csv(report)
            self.assertIn("EMAIL_EXPOSED", csv_text)

    def test_config_file_excluded_from_scan_and_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_path = write(root, "blind.json", {"authors": ["Alice Chen"]})
            write(root, "clean.md", "Anonymous evaluation.\n")
            code, stdout, _ = run(["audit", str(root), "--config", str(cfg_path), "--out", str(root / "out")])
            self.assertEqual(code, 0, stdout)
            # invalid target and malformed config
            self.assertEqual(run(["audit", str(root / "missing")])[0], 2)
            bad_cfg = write(root, "bad.json", "{invalid")
            self.assertEqual(run(["audit", str(root), "--config", str(bad_cfg)])[0], 2)

    def test_demo_reproduces_expected_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code, stdout, _ = run([
                "audit", str(ROOT / "demo"),
                "--config", str(ROOT / "demo" / "blind.json"),
                "--out", str(out),
            ])
            self.assertEqual(code, 2, stdout)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            codes = {i["code"] for i in report["issues"]}
            for expected in ("CAMERA_READY_FLAG", "AUTHOR_BLOCK_EXPOSED", "IDENTITY_LEAK",
                             "ACK_OR_FUNDING_EXPOSED", "EMAIL_EXPOSED", "NON_ANON_REPO_URL",
                             "LOCAL_USER_PATH", "SELF_CITE_FIRST_PERSON"):
                self.assertIn(expected, codes)


if __name__ == "__main__":
    unittest.main()
