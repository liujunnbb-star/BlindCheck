# BlindCheck · 双盲审稿去匿名化泄漏审计

一个忘记注释的 `\iclrfinalcopy`、一行注释里的本机路径，或一个个人 GitHub 链接，都可能让双盲投稿直接被 Desk Reject。

BlindCheck 是一个智能体 Skill 加离线 Python 静态审计器：扫描 `.tex`、`.bib`、`.md` 与补充材料文本，定位作者/机构块、终稿宏开关、用户指定的姓名/单位/基金号/账号泄漏（含注释）、未隐藏致谢、真实邮箱、非匿名代码仓库链接、本机绝对路径以及第一人称自引。

## 一分钟体验

```sh
python skills/blind-check/scripts/blind_check.py audit demo --config demo/blind.json --out demo/preview
```

合成示例（`demo/paper.tex`、`demo/refs.bib`、`demo/supplement/README.md`）故意埋入了未关闭的终稿宏、作者邮箱块、合成基金号与致谢、个人仓库链接、Unix/Windows 本机路径及第一人称自引。检查结果为 **14 个 ERROR、2 个 WARN、1 个 INFO**，退出码为 `2`。输出：`findings.csv`、`report.json`、`report.html`。

## 让智能体使用

把 `skills/blind-check` 复制到 `$CODEX_HOME/skills`、`~/.codex/skills` 或 `.claude/skills`。然后：

> 用 $blind-check 按我的作者、单位和基金号清单，在双盲投稿前审计整个稿件和补充材料目录，不要擅自修改原文。

## 范围与限制

- 离线、只用 Python 3.9+ 标准库；绝不执行目标目录里的任何代码。
- 仅做静态文本扫描：不检查编译后 PDF 属性、图片内嵌文字/EXIF 或外链 git 提交历史，投稿前请另行核对。
- 未公开稿件与报告请留在本地。

## 许可证

MIT。示例中的姓名、机构与基金号均为合成虚构数据。
