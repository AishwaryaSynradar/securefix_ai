# securefix-demo-target

Intentionally vulnerable Flask app used to demo SecureFix AI. Do not deploy.

Push this folder as its own GitHub repo (proposed name `securefix-demo-target`) and keep it
public so CodeQL code scanning is free. The CodeQL workflow runs on `main`, on `autofix` and on every
`securefix/**` branch so SecureFix can read rescan results.

| Endpoint | Intended CodeQL alert | Expected triage |
|---|---|---|
| `/user` | `py/sql-injection` (CWE-89) | REAL_ISSUE |
| `/ping` | `py/command-line-injection` (CWE-78) | REAL_ISSUE |
| `/download` | `py/path-injection` (CWE-22) | REAL_ISSUE |
| `/hello` | `py/reflective-xss` (CWE-79) | REAL_ISSUE |
| `/prefs` | `py/unsafe-deserialization` (CWE-502) | REAL_ISSUE |
| `/report` | `py/path-injection` (CWE-22), guarded by `is_safe_report_name` | FALSE_POSITIVE or NEEDS_HUMAN_REVIEW |

The alert list must be confirmed after the first CodeQL run; CodeQL may model some guards differently.

```bash
pip install -r requirements.txt
pytest
```
