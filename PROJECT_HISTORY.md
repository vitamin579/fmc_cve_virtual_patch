# Project History & Handoff

Read this first if you are an AI agent (or a person) picking up this project. It records what was built, why
each decision was made, what was verified, and what is still open. Read it together with
[AI_INSTRUCTIONS.md](./AI_INSTRUCTIONS.md) (the functional spec) and [README.md](./README.md) (user docs).

Last updated: 2026-12-10, after commit `57f3718`.

## 1. Project in one paragraph

`fmc_virtual_patch_interactive.py` is a single-file interactive Python CLI for Cisco Secure Firewall Management
Center (on-prem FMC or cloud-delivered cdFMC, 7.0+, Snort 3). It lists custom intrusion (IPS) policies, shows rule
counts per state for the chosen policy, finds the rules that reference a given CVE, and changes their state in that
policy (Alert / Block / Disable / Revert to default). This acts as a "virtual patch" for a CVE. It never deploys;
the user deploys from the FMC UI.

## 2. Current state

- Branch `main` is in sync with `origin/main` (`https://github.com/vitamin579/fmc_cve_virtual_patch.git`).
- Working tree is clean. `.env` (real credentials) exists locally, is git-ignored and has **never** been committed.
- Local-only refs `refs/agents/<session>/checkpoints/turn/*` exist (created by an earlier agent host). They are not
  pushed and contain no secrets or `.venv` files.
- Environment: `.venv` created with the built-in `venv` module (Python 3.15.2, requests 2.34, python-dotenv 1.2,
  rich 15.0, urllib3 2.8).

## 3. Conventions (must follow)

- Virtual environment: **built-in `venv` only, not `uv`** (deliberate change in commit `5ab337a`):
  `python3 -m venv .venv` (skip if it exists), `.venv/bin/python -m pip install -r requirements.txt`,
  run with `.venv/bin/python fmc_virtual_patch_interactive.py [--env-file PATH]`. Never use system Python.
- Dependencies: `requests`, `python-dotenv`, `rich` only.
- Single module, type hints, `rich` for UI. Never hard-code or print credentials.
- Keep README.md, AI_INSTRUCTIONS.md **and this file** in sync with any behaviour change.

## 4. Commit history and reasoning

| Commit | What changed | Why |
|---|---|---|
| `51266ba` First version of AI created project | Initial tool `fmc_cve_rules.py`. Downloaded **all** IPS rules of the policy (`/object/intrusionrules?filter=ipspolicy:…`) with a progress bar, counted states locally, searched CVEs locally (fallback: `fts:` full-text search). | First working version. |
| `8a11eb7` Modify to accelerate and streamline operations | Stopped downloading all rules. Rule counts now come from `GET …/policy/intrusionpolicies/{id}?includeCount=true` (`metadata.ruleCount`). CVE search now uses `GET …/policy/intrusionpolicies/{id}/intrusionrules?filter=cve:<CVE>`. Removed progress bar and `fts` fallback. | Downloading tens of thousands of rules was too slow. |
| `5ab337a` Change virtual environment requirements | Docs switched from `uv` to the built-in `venv` + `pip`. | User's choice for this project. |
| `134092b` Renamed repo and main file | `fmc_cve_rules.py` → `fmc_virtual_patch_interactive.py`; GitHub repo renamed to `fmc_cve_virtual_patch`. | Naming. |
| `961ab8f` Renamed files for consistence | README, AI_INSTRUCTIONS, `.env.example` updated to the new file name. | Docs still referenced the old name. |
| `57f3718` Some changes to avoid FMC search issues… | Safety fix for CVE matching (see §5), confirmation for multi-rule changes, search size limit, README note about deployment. | Result of the review below. |

## 5. Review session (2026-12-10) – findings and decisions

A full review of the folder and git history was done. Results:

**Verified OK**
- No secrets in git history; `.gitignore` covers `.env`, `.venv/`, `__pycache__/`, `*.pyc`.
- Script compiles; ruff (E,F,W,B,UP) is clean. Pyright reports one typing-only issue (see §6).
- Offline smoke test with mocked FMC responses passed: login and domain selection, policy listing with paging and
  system-policy filtering, HTTP 429 retry, re-login on HTTP 401, rule counts, CVE parsing, CVE filtering,
  Block/Disable/Revert changes, config error messages.

**Issue 1 – could change unrelated rules (FIXED in `57f3718`)**
- Old filter: `[r for r in rules if not rule_cves(r) or cve in rule_cves(r)]` kept every rule that had **no** CVE
  reference in its text. If FMC ignored the `cve:` filter (or returned rules without `ruleData`), the whole policy
  would "match"; the rule prompt defaults to `all`, so one Enter + Block could change thousands of rules.
- Fix (decided with the user):
  1. `rule_matches_cve()` keeps a rule **only** if `ruleData` or `msg` explicitly references the exact CVE
     (regex `(?:cve\s*,\s*|cve-)<CVE>(?!\d)`, so `2021-4422` ≠ `2021-44228`). Ignored rules are counted and reported.
  2. `MAX_CVE_RESULTS = 500`: `get_all(..., max_items=…)` raises `TooManyResultsError` after the first page if
     `paging.count` is larger; `find_cve_rules()` prints "Search aborted" and changes nothing.
  3. `confirm_change()` asks for confirmation (default **No**) when more than one rule is selected.
- Accepted trade-off: a real match whose text does not contain the CVE string is hidden rather than shown.

**Issue 3 – deploy reminder only for verified changes (DECIDED: no code change)**
- `apply_state()` prints the "not deployed" reminder only when at least one change is verified. The user chose to
  keep that and document it instead: README now says *Unverified*/*Failed* changes may still be saved on FMC.

## 6. Open items (not done yet)

Priority order:

1. **Validate against a real FMC / cdFMC** (nothing has been tested live). Use the API Explorer
   (`https://<fmc>/api/api-explorer`) to confirm:
   - `GET …/policy/intrusionpolicies/{id}/intrusionrules?filter=cve:<CVE>` is supported and actually filters;
   - `GET …/policy/intrusionpolicies/{id}?includeCount=true` returns `metadata.ruleCount`
     (keys `alert`, `block`, `disabled`, `drop`, `reject`, `pass`, `rewrite`, `overridden`);
   - the `PUT …/object/intrusionrules/{ruleId}` body in AI_INSTRUCTIONS.md is accepted;
   - `MAX_CVE_RESULTS = 500` is a sensible limit.
   Neither the `cve:` filter nor `includeCount` could be confirmed from Cisco's public documentation.
2. **Issue 4 – one API error ends the session.** An `FMCError` during search, count retrieval or policy listing
   propagates to `main()` and exits instead of returning to the policy list. Proposed fix: catch `FMCError` inside
   the loop in `run()`, print it and continue. User has not decided yet.
3. **Cosmetic / minor** (not requested yet):
   - README title is still "FMC – Find IPS Rules by CVE" (project is now called "virtual patch").
   - `urllib3` is imported directly but not listed in `requirements.txt` (comes in via `requests`).
   - File has a shebang but is not executable (`chmod +x`), ruff EXE001.
   - Pyright: `auth=(self.cfg.username, self.cfg.password)` is typed `str | None`; harmless at runtime because
     `load_config()` validates both.
4. **No automated tests in the repo.** The smoke test used in the review was a throwaway script that monkeypatched
   `requests.Session.post` / `requests.Session.request` with fake FMC responses. If tests are wanted, add them as
   `tests/` using the same mocking approach (standard library `unittest` keeps the dependency list unchanged).

## 7. Code map (`fmc_virtual_patch_interactive.py`)

| Area | Symbols |
|---|---|
| Constants | `SYSTEM_POLICY_NAMES`, `PAGE_LIMIT`, `MAX_RETRIES`, `REQUEST_TIMEOUT`, `MAX_CVE_RESULTS`, `MANDATORY_STATES`, `CVE_INPUT_RE` |
| Errors | `FMCError`, `TooManyResultsError(FMCError)` |
| Config | `Config`, `load_config()` (`FMC_TYPE=local` / `cdfmc`) |
| API client | `FMCClient`: `connect`, `_login_local`, `_cdfmc_domains`, `_select_domain`, `_request` (retries, re-login), `get_all` (paging, `max_items`), `list_custom_intrusion_policies`, `get_policy_with_counts`, `search_policy_rules_by_cve`, `get_rule`, `set_rule_state` |
| Rule helpers | `rule_state` (effective/default/override), `parse_cve`, `rule_matches_cve`, `styled` |
| UI steps | `choose_policy`, `policy_rule_counts`, `show_policy_summary`, `ask_cve`, `show_matches`, `find_cve_rules`, `select_rules`, `ask_new_state`, `confirm_change`, `apply_state` |
| Entry | `run()` (interactive loop), `main()` |

## 8. How to continue

1. `git pull`, then read this file, AI_INSTRUCTIONS.md and README.md.
2. Create/reuse `.venv` as in §3. `.env` must be created from `.env.example` by the user; never commit it.
3. Pick an item from §6, implement it, update docs, and add a new row to §4 and a note to §5/§6 here.
