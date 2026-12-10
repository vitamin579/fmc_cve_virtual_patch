# FMC – Find IPS Rules by CVE

Interactive Python CLI for Cisco Secure Firewall Management Center (on-prem **FMC** or cloud-delivered **cdFMC**).
It lets you pick a custom Snort 3 intrusion (IPS) policy, shows a summary of its rules, finds the rules that
reference a given CVE and changes their state in that policy. Only the rules matching the CVE are downloaded.

## Workflow

1. Connects to the FMC REST API (local FMC or cdFMC, selected in `.env`).
2. Lists all **non-default** intrusion policies (Cisco built-in base policies are hidden).
3. You select a policy.
4. Shows policy details and the number of rules in **Alert**, **Block** and **Disable** state (plus any other states such as Drop, Reject, Pass),
   using the rule counts FMC returns for the policy – the rules themselves are not downloaded.
5. Asks for a CVE in the format `YYYY-NNNNN` (e.g. `2021-44228`; the `CVE-` prefix is optional).
6. Queries FMC for the policy's rules with the filter `cve:<YYYY-NNNNN>`.
7. Shows every matching rule with its current state and whether it is a policy override or the default.
8. If several rules match, you choose one rule or **all**.
9. Offers to change the state: *Don't change*, *Alert*, *Block*, *Disable* or *Revert to default*
   (asks for confirmation when more than one rule is selected).
10. Saves the change on FMC and verifies it by reading the rule back.
11. Asks whether to start again (back to step 2) or quit.

> **Changes are saved but not deployed.** Deploy the policy to your devices from FMC when ready.
> The tool prints a deployment reminder only for verified changes. If a change shows *Unverified* or *Failed*,
> it may still have been saved, so check the policy in the FMC UI and deploy if it shows pending changes.

## Requirements

- Python 3.10+
- FMC / cdFMC **7.0 or later** with **Snort 3** intrusion policies
- An FMC user with permission to read and modify intrusion policies
  (use a dedicated API user – one account cannot be logged in to the UI and the API simultaneously)

## Setup

```bash
# create / reuse the virtual environment
python3 -m venv .venv                          # skip if .venv already exists
.venv/bin/python -m pip install -r requirements.txt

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
.venv/bin/python fmc_virtual_patch_interactive.py
# or with a different environment file
.venv/bin/python fmc_virtual_patch_interactive.py --env-file prod.env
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
| Policy rule counts | `GET .../policy/intrusionpolicies/{policyId}?includeCount=true` (`metadata.ruleCount`) |
| Find rules by CVE | `GET .../policy/intrusionpolicies/{policyId}/intrusionrules?filter=cve:{YYYY-NNNNN}&expanded=true&limit=1000` |
| Change state | `PUT .../object/intrusionrules/{ruleId}` with `ruleAction[{policy, overrideState}]` |
| Verify | `GET .../object/intrusionrules/{ruleId}` |

- A rule's effective state in a policy is `overrideState` if set, otherwise `defaultState`.
- CVE matching is done by FMC (`cve:` filter) and then checked locally: a rule is shown only if its rule text
  (`reference:cve,…`) or message references the exact CVE (e.g. `2021-4422` does not match `2021-44228`).
  Rules returned by FMC without such a reference are ignored, and the count of ignored rules is shown.
- If FMC returns more than 500 rules for a CVE search, the search is aborted: this means the `cve:` filter
  was ignored, and acting on the results could change unrelated rules.
- When several rules are selected, you must confirm the change (default *No*) before anything is sent to FMC.
- "Revert to default" sends `overrideState: DEFAULT`, which removes the policy override.
- Handles paging, API rate limiting (HTTP 429 retry), and expired tokens (automatic re-login for local FMC).

## Files

| File | Purpose |
|---|---|
| `fmc_virtual_patch_interactive.py` | The script |
| `.env.example` | Template for the environment file |
| `.env` | Your connection settings and credentials (not committed) |
| `requirements.txt` | Python dependencies (`requests`, `python-dotenv`, `rich`) |
| `AI_INSTRUCTIONS.md` | Specification/prompt to recreate or extend this tool with another AI assistant |
| `PROJECT_HISTORY.md` | Project history, decisions and open items – the starting point for the next developer or AI agent |

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Authentication failed (HTTP 401)` | Wrong credentials, or user lacks API access |
| SSL errors | Set `FMC_VERIFY_SSL=false` or point it to your CA bundle |
| No policies listed | Only custom policies are shown; create one based on a Cisco base policy |
| `HTTP 404` on intrusion rules | FMC older than 7.0 or policy not Snort 3 |
| Change shows *Unverified* | FMC accepted the request but returned a different state; check the policy in the UI |
| `Search aborted: FMC returned N items…` | FMC ignored the `cve:` filter (unsupported version?); no rules were changed |
| `Ignored N rule(s) returned by FMC…` | FMC returned rules whose text doesn't reference the CVE; they are hidden for safety |
