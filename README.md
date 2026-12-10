# FMC – Find IPS Rules by CVE

Interactive Python CLI for Cisco Secure Firewall Management Center (on-prem **FMC** or cloud-delivered **cdFMC**).
It lets you pick a custom Snort 3 intrusion (IPS) policy, shows a summary of its rules, finds the rules that
reference a given CVE and changes their state in that policy.

## Workflow

1. Connects to the FMC REST API (local FMC or cdFMC, selected in `.env`).
2. Lists all **non-default** intrusion policies (Cisco built-in base policies are hidden).
3. You select a policy.
4. Downloads all Snort 3 IPS rules for that policy (paged, with progress bar).
5. Shows policy details and the number of rules in **Alert**, **Block** and **Disable** state (plus any other states such as Drop, Reject, Pass).
6. Asks for a CVE in the format `YYYY-NNNNN` (e.g. `2021-44228`; the `CVE-` prefix is optional).
7. Shows every rule in the policy referencing that CVE with its current state and whether it is a policy override or the default.
8. If several rules match, you choose one rule or **all**.
9. Offers to change the state: *Don't change*, *Alert*, *Block*, *Disable* or *Revert to default*.
10. Saves the change on FMC and verifies it by reading the rule back.
11. Asks whether to start again (back to step 2) or quit.

> **Changes are saved but not deployed.** Deploy the policy to your devices from FMC when ready.

## Requirements

- Python 3.10+
- FMC / cdFMC **7.0 or later** with **Snort 3** intrusion policies
- An FMC user with permission to read and modify intrusion policies
  (use a dedicated API user – one account cannot be logged in to the UI and the API simultaneously)

## Setup

```bash
# create / reuse the virtual environment
uv venv .venv                      # skip if .venv already exists
uv pip install --python .venv/bin/python -r requirements.txt

# configure the connection
cp .env.example .env
# edit .env
```

### `.env` settings

| Variable | Used for | Description |
|---|---|---|
| `FMC_TYPE` | both | `local` (on-prem FMC) or `cdfmc` (cloud-delivered FMC) |
| `FMC_HOST` | local | FMC hostname/IP, optionally with scheme/port |
| `FMC_USERNAME` / `FMC_PASSWORD` | local | API user credentials |
| `FMC_VERIFY_SSL` | local | `true`, `false` or path to a CA bundle |
| `FMC_DOMAIN` | local | Optional domain name or UUID (default `Global`) |
| `CDFMC_REGION` | cdfmc | `us`, `eu`, `apj`, `au`, `in` or `uae` |
| `CDFMC_API_TOKEN` | cdfmc | Token from *Security Cloud Control → Settings → User Management → Generate API Token* |
| `CDFMC_BASE_URL` | cdfmc | Optional full base URL override |
| `CDFMC_DOMAIN` | cdfmc | Optional domain name or UUID (default `Global`) |
| `CDFMC_VERIFY_SSL` | cdfmc | `true`, `false` or path to a CA bundle |

`.env` is listed in `.gitignore` – never commit it.

## Usage

```bash
.venv/bin/python fmc_cve_rules.py
# or with a different environment file
.venv/bin/python fmc_cve_rules.py --env-file prod.env
```

Press `Ctrl+C` at any time to exit.

## How it works (API calls)

All configuration calls use `/api/fmc_config/v1/domain/{domainUUID}` prefixed by:
- local: `https://<FMC_HOST>`
- cdFMC: `https://api.<region>.security.cisco.com/firewall/v1/cdfmc`

| Step | Method & endpoint |
|---|---|
| Login (local) | `POST /api/fmc_platform/v1/auth/generatetoken` (Basic auth → `X-auth-access-token`, `DOMAINS` headers) |
| Domains (cdFMC) | `GET /api/fmc_platform/v1/info/domain` (Bearer token) |
| List policies | `GET .../policy/intrusionpolicies?expanded=true` |
| Download rules | `GET .../object/intrusionrules?filter=ipspolicy:{policyId}&expanded=true&limit=1000&offset=N` |
| Change state | `PUT .../object/intrusionrules/{ruleId}` with `ruleAction[{policy, overrideState}]` |
| Verify | `GET .../object/intrusionrules/{ruleId}` |

- A rule's effective state in a policy is `overrideState` if set, otherwise `defaultState`.
- CVEs are matched in the rule text (`reference:cve,YYYY-NNNNN`) and in the rule message.
- "Revert to default" sends `overrideState: DEFAULT`, which removes the policy override.
- Handles paging, API rate limiting (HTTP 429 retry), and expired tokens (automatic re-login for local FMC).

## Files

| File | Purpose |
|---|---|
| `fmc_cve_rules.py` | The script |
| `.env.example` | Template for the environment file |
| `.env` | Your connection settings and credentials (not committed) |
| `requirements.txt` | Python dependencies (`requests`, `python-dotenv`, `rich`) |
| `AI_INSTRUCTIONS.md` | Specification/prompt to recreate or extend this tool with another AI assistant |

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Authentication failed (HTTP 401)` | Wrong credentials, or user lacks API access |
| SSL errors | Set `FMC_VERIFY_SSL=false` or point it to your CA bundle |
| No policies listed | Only custom policies are shown; create one based on a Cisco base policy |
| `HTTP 404` on intrusion rules | FMC older than 7.0 or policy not Snort 3 |
| Change shows *Unverified* | FMC accepted the request but returned a different state; check the policy in the UI |
