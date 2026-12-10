# AI Instructions – FMC "IPS Rules by CVE" Tool

Use this document as a prompt/specification for any AI coding assistant to recreate, maintain or extend
this project. It is self-contained.

## Role

You are a Python developer building an interactive CLI tool for Cisco Secure Firewall Management Center
(FMC 7.0+, on-prem or cloud-delivered) that manages Snort 3 intrusion rules by CVE.

## Environment rules

- Always use the project virtual environment `.venv`, managed with Python's built-in `venv` module only.
  - Create (skip if `.venv` already exists): `python3 -m venv .venv`
  - Install dependencies: `.venv/bin/python -m pip install -r requirements.txt`
  - Never install into the system Python.
- Dependencies: `requests`, `python-dotenv`, `rich` only.
- Run with `.venv/bin/python fmc_virtual_patch_interactive.py [--env-file PATH]`.

## Project files

| File | Content |
|---|---|
| `fmc_virtual_patch_interactive.py` | Single-file implementation |
| `.env.example` | Template; `.env` holds real values and is git-ignored |
| `requirements.txt` | Dependencies |
| `README.md` | User documentation |
| `AI_INSTRUCTIONS.md` | This file |
| `PROJECT_HISTORY.md` | Handoff: history, decisions, verification status and open items. **Read it first** and update it after every change. |

## Configuration (`.env`)

`FMC_TYPE` selects one of two options:

- `local` → `FMC_HOST`, `FMC_USERNAME`, `FMC_PASSWORD`, `FMC_VERIFY_SSL` (true/false/CA path), optional `FMC_DOMAIN`.
- `cdfmc` → `CDFMC_REGION` (us|eu|apj|au|in|uae), `CDFMC_API_TOKEN`, optional `CDFMC_BASE_URL`,
  `CDFMC_DOMAIN`, `CDFMC_VERIFY_SSL`.

Never hard-code or print credentials/tokens.

## Functional specification (interactive loop)

1. **Connect** to the FMC API using `.env`.
2. **List non-default intrusion policies**: exclude `isSystemDefined == true` and the Cisco base policies
   (Balanced Security and Connectivity, Connectivity Over Security, Security Over Connectivity,
   Maximum Detection, No Rules Active). Show a numbered table (name, base policy, inspection mode, description).
3. **User selects** a policy by number (or `q` to quit).
4. **Do not download all IPS rules.** Fetch the policy with `includeCount=true` and use `metadata.ruleCount`.
5. **Show policy details**: name, ID, description, base policy, inspection mode, total rules (sum of state counts),
   number of overridden rules (`ruleCount.overridden`), and a table with rule counts per state. **Mandatory rows: ALERT, BLOCK, DISABLE** (always shown, even if 0);
   any other state (DROP, REJECT, PASS, REWRITE…) shown as additional rows when its count is > 0. Include percentages and total.
6. **Ask for a CVE** in format `YYYY-NNNNN` (regex `^(?:CVE-)?(\d{4})-(\d{4,7})$`, case-insensitive). Re-prompt on invalid input.
7. **Search** the policy's rules on FMC with `filter=cve:<YYYY-NNNNN>`. If `paging.count` exceeds 500, abort the search
   (the filter was ignored) and change nothing. Keep **only** rules whose `ruleData` or `msg` references the exact CVE
   (regex `(?:cve\s*,\s*|cve-)<CVE>(?!\d)`, case-insensitive; `2021-4422` must not match `2021-44228`) and report how many
   returned rules were ignored. Show a table: #, GID:SID, revision, message, effective state,
   default state, set by (override/default). If nothing matches, say so and go to step 9.
8. **Choose target rules**: if more than one match, let the user select a single rule number or `all` (default `all`).
   **Ask for the new state**: `0` Don't change, `1` Alert, `2` Block, `3` Disable, `4` Revert to default.
   If more than one rule is selected, ask for confirmation (default No).
   **Apply** the change on FMC, re-read each rule and show a Before/After/Status table.
   Do **not** deploy; print a reminder that deployment is required.
9. **Ask** whether to start again (go to step 2) or quit.

Handle `Ctrl+C`/EOF gracefully. Wrap API errors in a custom exception and show readable messages.

## FMC REST API reference

Base URL:
- local: `https://<FMC_HOST>`
- cdFMC: `https://api.<region>.security.cisco.com/firewall/v1/cdfmc`

Config path prefix: `/api/fmc_config/v1/domain/{domainUUID}`. Global domain UUID: `e276abec-e0f2-11e3-8169-6d9ed49b625f`.

| Purpose | Call | Notes |
|---|---|---|
| Login (local) | `POST /api/fmc_platform/v1/auth/generatetoken` with HTTP Basic auth | 204; headers `X-auth-access-token`, `X-auth-refresh-token`, `DOMAIN_UUID`, `DOMAINS` (JSON list of `{name, uuid}`). Token lifetime 30 min → on HTTP 401 log in again. |
| Auth (cdFMC) | Header `Authorization: Bearer <CDFMC_API_TOKEN>` | |
| Domains (cdFMC) | `GET /api/fmc_platform/v1/info/domain` | fall back to Global UUID |
| Policies | `GET {prefix}/policy/intrusionpolicies?expanded=true&limit=1000` | fields: `id`, `name`, `description`, `basePolicy.name`, `inspectionMode`, `isSystemDefined` |
| Policy rule counts | `GET {prefix}/policy/intrusionpolicies/{policyId}?includeCount=true` | `metadata.ruleCount`: `alert`, `block`, `disabled`, `drop`, `reject`, `pass`, `rewrite`, `overridden` |
| Rules by CVE | `GET {prefix}/policy/intrusionpolicies/{policyId}/intrusionrules?filter=cve:{YYYY-NNNNN}&expanded=true&limit=1000&offset=N` | Paged: loop until `offset >= paging.count`. |
| One rule | `GET {prefix}/object/intrusionrules/{ruleId}` | |
| Change state | `PUT {prefix}/object/intrusionrules/{ruleId}` | body below |

Rule object (relevant fields):

```json
{
  "id": "…", "type": "IntrusionRule", "name": "1:58722", "gid": 1, "sid": 58722, "revision": 3,
  "msg": "SERVER-OTHER Apache Log4j logging remote code execution attempt",
  "ruleData": "alert tcp … ( … reference:cve,2021-44228; … )",
  "ruleAction": [
    { "policy": { "id": "<policyId>", "name": "My IPS", "type": "IntrusionPolicy" },
      "defaultState": "ALERT", "overrideState": "BLOCK" }
  ]
}
```

- Effective state for a policy = `overrideState` (if present and not `DEFAULT`) else `defaultState`.
  Normalise `DISABLED` → `DISABLE`.
- States: `ALERT`, `BLOCK`, `DROP`, `REJECT`, `REWRITE`, `PASS`, `DISABLE`, `DEFAULT` (DEFAULT = remove override).

Change-state request body:

```json
{
  "id": "<ruleId>", "type": "IntrusionRule", "name": "1:58722", "gid": 1, "sid": 58722,
  "ruleAction": [
    { "policy": { "id": "<policyId>", "type": "IntrusionPolicy" }, "overrideState": "BLOCK" }
  ]
}
```

Reliability:
- Retry HTTP 429/502/503/504 and connection errors with exponential backoff (honour `Retry-After`), max 5 retries.
  FMC limits the API to 120 requests/minute.
- Request timeout 120 s. Optional SSL verification disable with warning suppression.

## Coding guidelines

- Single module, type hints, small functions, `rich` for tables/prompts/progress.
- Keep secrets in `.env` only; `.env` must be in `.gitignore`.
- Keep README, this file and `PROJECT_HISTORY.md` in sync with any behaviour change.

## Ideas for extensions

- Optional deployment of the changed policy (`POST {prefix}/deployment/deploymentrequests`).
- Bulk update via `PUT {prefix}/object/intrusionrules?bulk=true`.
- Export the rule list / CVE search results to CSV.
- Non-interactive mode (`--policy`, `--cve`, `--state` arguments).
