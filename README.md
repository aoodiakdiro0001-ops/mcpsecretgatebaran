# MCPSecretGateBaran - stop secrets leaking through MCP and agent configs

**One command finds literal API keys inside `.mcp.json`, `.cursor/mcp.json` and `.claude/settings*.json`, rewrites them to `${ENV_VAR}`, adds the file to `.gitignore`, and installs a pre-commit hook that blocks the commit.**

```bash
python3 mcpsecretgate.py scan .
python3 mcpsecretgate.py scan --staged --strict     # what the hook runs
python3 mcpsecretgate.py scan --home                # ~/.cursor ~/.claude ~/.config
python3 mcpsecretgate.py fix .mcp.json              # rewrite + .gitignore
python3 mcpsecretgate.py install-hook .             # pre-commit gate
```

Python 3.8+ standard library only. It never prints a full secret (masked only) and never opens `.env` files.

## The problem it solves

Agent configs are where keys now live: an `env` block with a literal token, a committed `.mcp.json`, a settings file with an API key. They reach GitHub because they look like configuration, not source. And commits written by AI agents leak secrets at a higher rate than human ones, so the review step that used to catch them is exactly the step that is now automated.

MCPSecretGate checks the config surface, and the staged diff, before the commit exists.

## What you get

- **Config scanner** - `.mcp.json`, `mcp.json`, `mcp_config.json`, `mcp-servers.json`, `claude_desktop_config.json`, and `settings*.json` under `.cursor/`, `.claude/`, `.vscode/`, `.codex/`, `.config/`. `--home` adds the user-level folders.
- **Env references are respected** - `${OPENAI_API_KEY}`, `$TOKEN`, `env:TOKEN` and `process.env.TOKEN` are not flagged; literal values are.
- **Two detection layers** - known key formats (`sk-`, `ghp_`, `AKIA`, `xox*`, `AIza`, Stripe live, JWT, private-key blocks) plus a secret-named key with Shannon entropy >= 3.5 for everything else.
- **JSONC tolerant** - comments and duplicate keys still get scanned by a line fallback when strict JSON parsing fails.
- **AI attribution warning** - detects `Co-Authored-By: Claude/Codex/Copilot`, "Generated with ...", or 🤖 in staged changes and tells you to review twice.
- **Opt-in live validation** - `--live-validate` asks the provider whether a key is still valid (GitHub, OpenAI, Slack, Stripe). It is **off by default** because it sends the key to the provider; only use it on keys you own.
- **Auto refactor** - `fix` replaces the literal with `${ENV_VAR}`, appends the file to `.gitignore` (opt out with `--no-gitignore`), and supports `--dry-run`.
- **Pre-commit hook** - `install-hook` writes an executable hook that runs `scan --staged --strict`; an existing hook is backed up, never silently overwritten (`--force` needed).
- **`--json`** for machines, with the secret value always excluded.

## Proof from this build

`examples/risky/.mcp.json` has one env reference and one literal token:

```
$ python3 mcpsecretgate.py scan examples/risky
MCPSecretGateBaran 1.0.0 - literal secrets in agent configs
================================================================
Scanned 1 file(s) · 1 secret(s)

[SECRET] .mcp.json:8  mcpServers.fetch.env.SERVICE_TOKEN
         generic  aB3d…4t  (secret-named key with high entropy)
         fix: replace with ${SERVICE_TOKEN}

NEXT: python3 mcpsecretgate.py fix <path>
BLOCKED: 1 literal secret(s) must be fixed before commit.
```

**13/13 unit tests pass** (`python3 -m unittest discover -s tests -v`): literal detection, env references, generic entropy, low-entropy rejection, masking, JSONC fallback, fix + `.gitignore`, dry-run, hook install/refuse/force, git requirement, staged scanning, exit codes and the live validator with a fake opener.

## What's in the ZIP

`mcpsecretgate.py` (single file, stdlib only), the 13-test suite, `examples/risky/.mcp.json`, `.pre-commit-hooks.yaml`, README and MIT LICENSE.

## Requirements

Python 3.8+ standard library only. `git` for `--staged` and `install-hook`.

## Honest scope

- Detection is pattern + entropy heuristics; it reduces risk and cannot prove absence.
- The line fallback can report a slightly different key path than the JSON walk (the value is the same, and it is de-duplicated).
- `--live-validate` sends the key to its provider - that is the point and the risk. It is opt-in and never runs in the hook.
- The hook blocks the commit; it does not rewrite your staged files (the hook cannot safely modify the index). Run `fix`, then re-stage.

---

# العربية - MCPSecretGateBaran

**أمر واحد يجد مفاتيح API الحرفية داخل `.mcp.json` و`.cursor/mcp.json` و`.claude/settings*.json`، ويعيد كتابتها `${ENV_VAR}`، ويضيف الملف إلى `.gitignore`، ويثبّت pre-commit hook يمنع الالتزام.**

- **مراجع البيئة محترمة:** `${OPENAI_API_KEY}` و`$TOKEN` و`env:TOKEN` لا تُعلَّم؛ القيم الحرفية تُعلَّم.
- **طبقتا كشف:** أنماط مفاتيح معروفة (`sk-` · `ghp_` · `AKIA` · `xox*` · `AIza` · Stripe · JWT · كتل المفاتيح الخاصة) + اسم مفتاح يدل على السر مع إنتروبيا Shannon ≥ 3.5.
- **تحقق حي اختياري** (`--live-validate`): يسأل المزوّد هل المفتاح صالح — **معطّل افتراضياً** لأنه يرسل المفتاح إلى المزوّد، ولا يُشغّل إلا على مفاتيح تملكها.
- **إصلاح تلقائي** بأمر `fix` مع `--dry-run`، و**hook** يمنع الالتزام ويحفظ أي hook قديم قبل استبداله.
- **تنبيه الالتزامات الموقّعة بالذكاء الاصطناعي:** يكشف `Co-Authored-By: Claude/Codex/Copilot` أو 🤖 فينصح بالمراجعة مرتين.
- **لا يطبع سراً كاملاً أبداً** (يقنّعه) **ولا يفتح ملفات `.env` أبداً**.
- **13/13 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · بلا شبكة افتراضياً.
- **النطاق بصدق:** الكشف استدلالي بالأنماط والإنتروبيا ولا يثبت غياب الأسرار؛ `--live-validate` يرسل المفتاح للمزوّد وهذا هو خطرها المقصود؛ والـhook يمنع الالتزام ولا يعيد كتابة الملفات الملتزمة.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** mcp, secrets, security, pre-commit, api-keys, devsecops, ai-agents, python, cli, gitignore
