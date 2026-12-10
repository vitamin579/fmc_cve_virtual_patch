#!/usr/bin/env python3
"""Interactive tool to find Snort 3 IPS rules by CVE in a Cisco FMC / cdFMC
intrusion policy and change their state (Alert / Block / Disable / Default)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any

import requests
import urllib3
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

console = Console()

GLOBAL_DOMAIN_UUID = "e276abec-e0f2-11e3-8169-6d9ed49b625f"
CDFMC_REGIONS = {"us", "eu", "apj", "au", "in", "uae"}
SYSTEM_POLICY_NAMES = {
    "balanced security and connectivity",
    "connectivity over security",
    "security over connectivity",
    "maximum detection",
    "no rules active",
}
PAGE_LIMIT = 1000
MAX_RETRIES = 5
REQUEST_TIMEOUT = 120
# A single CVE maps to a handful of rules; more than this means FMC ignored the cve: filter.
MAX_CVE_RESULTS = 500

STATE_STYLES = {
    "ALERT": "yellow",
    "BLOCK": "red",
    "DROP": "red",
    "REJECT": "red",
    "DISABLE": "dim",
    "PASS": "green",
    "REWRITE": "cyan",
}
MANDATORY_STATES = ("ALERT", "BLOCK", "DISABLE")
CVE_INPUT_RE = re.compile(r"^(?:CVE-)?(\d{4})-(\d{4,7})$", re.IGNORECASE)


class FMCError(Exception):
    pass


class TooManyResultsError(FMCError):
    pass


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclass
class Config:
    fmc_type: str
    root_url: str
    verify_ssl: bool | str
    domain: str | None
    username: str | None = None
    password: str | None = None
    api_token: str | None = None


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name, default)
    return value.strip() if isinstance(value, str) and value.strip() else default


def _parse_verify(value: str | None) -> bool | str:
    if value is None:
        return True
    if value.lower() in {"false", "0", "no", "off"}:
        return False
    if value.lower() in {"true", "1", "yes", "on"}:
        return True
    return value  # path to a CA bundle


def load_config(env_file: str) -> Config:
    if not os.path.isfile(env_file):
        raise FMCError(f"Environment file '{env_file}' not found. Copy .env.example to .env and fill it in.")
    load_dotenv(env_file, override=True)

    fmc_type = (_env("FMC_TYPE") or "").lower()
    if fmc_type == "local":
        host = _env("FMC_HOST")
        username, password = _env("FMC_USERNAME"), _env("FMC_PASSWORD")
        if not (host and username and password):
            raise FMCError("FMC_HOST, FMC_USERNAME and FMC_PASSWORD are required when FMC_TYPE=local.")
        root = host if host.startswith(("http://", "https://")) else f"https://{host}"
        return Config(
            fmc_type="local",
            root_url=root.rstrip("/"),
            verify_ssl=_parse_verify(_env("FMC_VERIFY_SSL", "true")),
            domain=_env("FMC_DOMAIN"),
            username=username,
            password=password,
        )

    if fmc_type == "cdfmc":
        token = _env("CDFMC_API_TOKEN")
        if not token:
            raise FMCError("CDFMC_API_TOKEN is required when FMC_TYPE=cdfmc.")
        base = _env("CDFMC_BASE_URL")
        if not base:
            region = (_env("CDFMC_REGION") or "").lower()
            if region not in CDFMC_REGIONS:
                raise FMCError(f"Set CDFMC_REGION to one of {sorted(CDFMC_REGIONS)} or set CDFMC_BASE_URL.")
            base = f"https://api.{region}.security.cisco.com/firewall/v1/cdfmc"
        return Config(
            fmc_type="cdfmc",
            root_url=base.rstrip("/"),
            verify_ssl=_parse_verify(_env("CDFMC_VERIFY_SSL", "true")),
            domain=_env("CDFMC_DOMAIN"),
            api_token=token,
        )

    raise FMCError("FMC_TYPE must be 'local' or 'cdfmc' in the environment file.")


# --------------------------------------------------------------------------- #
# FMC API client
# --------------------------------------------------------------------------- #
class FMCClient:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.session = requests.Session()
        self.session.verify = cfg.verify_ssl
        self.session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
        self.domain_uuid: str | None = None
        self.domain_name: str | None = None
        if cfg.verify_ssl is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # ---- authentication -------------------------------------------------- #
    def connect(self) -> None:
        if self.cfg.fmc_type == "local":
            domains = self._login_local()
        else:
            self.session.headers["Authorization"] = f"Bearer {self.cfg.api_token}"
            domains = self._cdfmc_domains()
        self._select_domain(domains)

    def _login_local(self) -> list[dict[str, str]]:
        url = f"{self.cfg.root_url}/api/fmc_platform/v1/auth/generatetoken"
        self.session.headers.pop("X-auth-access-token", None)
        try:
            resp = self.session.post(url, auth=(self.cfg.username, self.cfg.password), timeout=REQUEST_TIMEOUT)
        except requests.RequestException as exc:
            raise FMCError(f"Cannot reach FMC at {self.cfg.root_url}: {exc}") from exc
        if resp.status_code != 204:
            raise FMCError(f"Authentication failed (HTTP {resp.status_code}): {_error_text(resp)}")
        token = resp.headers.get("X-auth-access-token")
        if not token:
            raise FMCError("FMC did not return an access token.")
        self.session.headers["X-auth-access-token"] = token
        try:
            domains = json.loads(resp.headers.get("DOMAINS", "[]"))
        except json.JSONDecodeError:
            domains = []
        if not domains and resp.headers.get("DOMAIN_UUID"):
            domains = [{"name": "Global", "uuid": resp.headers["DOMAIN_UUID"]}]
        return domains

    def _cdfmc_domains(self) -> list[dict[str, str]]:
        try:
            data = self._request("GET", "/api/fmc_platform/v1/info/domain").json()
            return [{"name": d.get("name", ""), "uuid": d.get("uuid", "")} for d in data.get("items", [])]
        except FMCError as exc:
            if "HTTP 401" in str(exc) or "HTTP 403" in str(exc):
                raise
            return [{"name": "Global", "uuid": GLOBAL_DOMAIN_UUID}]

    def _select_domain(self, domains: list[dict[str, str]]) -> None:
        wanted = self.cfg.domain
        if wanted:
            for d in domains:
                if wanted.lower() in {d.get("uuid", "").lower(), d.get("name", "").lower()}:
                    self.domain_uuid, self.domain_name = d["uuid"], d["name"]
                    return
            if re.fullmatch(r"[0-9a-fA-F-]{36}", wanted):
                self.domain_uuid, self.domain_name = wanted, wanted
                return
            raise FMCError(f"Domain '{wanted}' not found. Available: {', '.join(d['name'] for d in domains)}")
        if not domains:
            self.domain_uuid, self.domain_name = GLOBAL_DOMAIN_UUID, "Global"
            return
        globals_ = [d for d in domains if d.get("name", "").lower() == "global"]
        chosen = globals_[0] if globals_ else domains[0]
        self.domain_uuid, self.domain_name = chosen["uuid"], chosen["name"]

    # ---- low-level HTTP --------------------------------------------------- #
    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        url = f"{self.cfg.root_url}{path}"
        reauthed = False
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self.session.request(method, url, timeout=REQUEST_TIMEOUT, **kwargs)
            except requests.RequestException as exc:
                if attempt < MAX_RETRIES:
                    time.sleep(2**attempt)
                    continue
                raise FMCError(f"{method} {path} failed: {exc}") from exc

            if resp.status_code == 401 and self.cfg.fmc_type == "local" and not reauthed:
                self._login_local()  # token expired -> log in again
                reauthed = True
                continue
            if resp.status_code in (429, 502, 503, 504) and attempt < MAX_RETRIES:
                retry_after = resp.headers.get("Retry-After", "")
                time.sleep(float(retry_after) if retry_after.isdigit() else min(2 ** (attempt + 1), 30))
                continue
            if resp.status_code >= 400:
                raise FMCError(f"{method} {path} -> HTTP {resp.status_code}: {_error_text(resp)}")
            return resp
        raise FMCError(f"{method} {path} failed after {MAX_RETRIES} retries.")

    @property
    def _cfg_path(self) -> str:
        return f"/api/fmc_config/v1/domain/{self.domain_uuid}"

    def get_all(
        self, path: str, params: dict[str, Any] | None = None, max_items: int | None = None
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        offset = 0
        while True:
            query = {"expanded": "true", "limit": PAGE_LIMIT, "offset": offset, **(params or {})}
            data = self._request("GET", f"{self._cfg_path}{path}", params=query).json()
            page = data.get("items", [])
            items.extend(page)
            total = data.get("paging", {}).get("count", len(items))
            if max_items is not None and total > max_items:
                raise TooManyResultsError(f"FMC returned {total:,} items, above the safety limit of {max_items:,}.")
            offset += len(page)
            if not page or offset >= total:
                return items

    # ---- business methods ------------------------------------------------- #
    def list_custom_intrusion_policies(self) -> list[dict[str, Any]]:
        policies = self.get_all("/policy/intrusionpolicies")
        custom = [
            p
            for p in policies
            if not p.get("isSystemDefined")
            and not p.get("metadata", {}).get("isSystemDefined")
            and p.get("name", "").strip().lower() not in SYSTEM_POLICY_NAMES
        ]
        return sorted(custom, key=lambda p: p.get("name", "").lower())

    def get_policy_with_counts(self, policy_id: str) -> dict[str, Any]:
        path = f"{self._cfg_path}/policy/intrusionpolicies/{policy_id}"
        return self._request("GET", path, params={"includeCount": "true"}).json()

    def search_policy_rules_by_cve(self, policy_id: str, cve: str) -> list[dict[str, Any]]:
        return self.get_all(
            f"/policy/intrusionpolicies/{policy_id}/intrusionrules", {"filter": f"cve:{cve}"}, MAX_CVE_RESULTS
        )

    def get_rule(self, rule_id: str) -> dict[str, Any]:
        return self._request("GET", f"{self._cfg_path}/object/intrusionrules/{rule_id}").json()

    def set_rule_state(self, rule: dict[str, Any], policy: dict[str, Any], state: str) -> dict[str, Any]:
        body = {
            "id": rule["id"],
            "type": "IntrusionRule",
            "name": rule.get("name"),
            "gid": rule.get("gid"),
            "sid": rule.get("sid"),
            "ruleAction": [
                {
                    "policy": {"id": policy["id"], "type": "IntrusionPolicy", "name": policy.get("name")},
                    "overrideState": state,
                }
            ],
        }
        self._request("PUT", f"{self._cfg_path}/object/intrusionrules/{rule['id']}", json=body)
        return self.get_rule(rule["id"])


def _error_text(resp: requests.Response) -> str:
    try:
        data = resp.json()
        messages = [m.get("description", "") for m in data.get("error", {}).get("messages", [])]
        return "; ".join(m for m in messages if m) or json.dumps(data)[:500]
    except ValueError:
        return resp.text[:500] or resp.reason


# --------------------------------------------------------------------------- #
# Rule helpers
# --------------------------------------------------------------------------- #
def _norm_state(state: str | None) -> str | None:
    if not state:
        return None
    state = state.upper()
    return "DISABLE" if state == "DISABLED" else state


def find_rule_action(rule: dict[str, Any], policy_id: str) -> dict[str, Any] | None:
    for action in rule.get("ruleAction") or []:
        if (action.get("policy") or {}).get("id") == policy_id:
            return action
    return None


def rule_state(rule: dict[str, Any], policy_id: str) -> tuple[str, str | None, str | None]:
    """Return (effective_state, default_state, override_state) for the policy."""
    action = find_rule_action(rule, policy_id) or {}
    default = _norm_state(action.get("defaultState") or rule.get("defaultState"))
    override = _norm_state(action.get("overrideState") or (None if action else rule.get("overrideState")))
    if override == "DEFAULT":
        override = None
    return override or default or "UNKNOWN", default, override


def parse_cve(text: str) -> str | None:
    match = CVE_INPUT_RE.match(text.strip())
    return f"{match.group(1)}-{match.group(2)}" if match else None


def rule_matches_cve(rule: dict[str, Any], cve: str) -> bool:
    """True only if the rule text or message explicitly references this exact CVE."""
    pattern = re.compile(rf"(?:cve\s*,\s*|cve-){re.escape(cve)}(?!\d)", re.IGNORECASE)
    return bool(pattern.search(rule.get("ruleData") or "") or pattern.search(rule.get("msg") or ""))


def styled(state: str | None) -> str:
    if not state:
        return "-"
    color = STATE_STYLES.get(state)
    return f"[{color}]{state}[/{color}]" if color else state


# --------------------------------------------------------------------------- #
# UI steps
# --------------------------------------------------------------------------- #
def choose_policy(policies: list[dict[str, Any]]) -> dict[str, Any] | None:
    table = Table(title="Custom Intrusion (IPS) Policies", header_style="bold cyan")
    table.add_column("#", justify="right")
    table.add_column("Name", style="bold")
    table.add_column("Base policy")
    table.add_column("Inspection mode")
    table.add_column("Description", overflow="fold")
    for i, p in enumerate(policies, 1):
        table.add_row(
            str(i),
            p.get("name", ""),
            (p.get("basePolicy") or {}).get("name", "-"),
            p.get("inspectionMode", "-"),
            p.get("description", "") or "",
        )
    console.print(table)
    choices = [str(i) for i in range(1, len(policies) + 1)] + ["q"]
    answer = Prompt.ask("Select a policy number ([bold]q[/bold] to quit)", choices=choices, show_choices=False)
    return None if answer == "q" else policies[int(answer) - 1]


def policy_rule_counts(policy: dict[str, Any]) -> tuple[Counter[str], int | None]:
    """Return (rules per state, overridden rules) from the policy's metadata.ruleCount."""
    raw = (policy.get("metadata") or {}).get("ruleCount") or policy.get("ruleCount") or {}
    states: Counter[str] = Counter()
    overrides: int | None = None
    for key, value in raw.items():
        if not isinstance(value, int):
            continue
        if key.lower() == "overridden":
            overrides = value
        else:
            states[_norm_state(key) or key.upper()] += value
    return states, overrides


def show_policy_summary(policy: dict[str, Any]) -> None:
    states, overrides = policy_rule_counts(policy)
    total = sum(states.values())

    info = Table.grid(padding=(0, 2))
    info.add_column(style="bold")
    info.add_column()
    info.add_row("Name", policy.get("name", ""))
    info.add_row("ID", policy.get("id", ""))
    info.add_row("Description", policy.get("description", "") or "-")
    info.add_row("Base policy", (policy.get("basePolicy") or {}).get("name", "-"))
    info.add_row("Inspection mode", policy.get("inspectionMode", "-"))
    info.add_row("Total rules", f"{total:,}")
    info.add_row("Overridden rules", f"{overrides:,}" if overrides is not None else "-")
    console.print(Panel(info, title="Policy details", border_style="cyan"))
    if not states:
        console.print("[yellow]FMC did not return rule counts for this policy.[/yellow]")
        return

    table = Table(title="Rules by state", header_style="bold cyan")
    table.add_column("State")
    table.add_column("Rules", justify="right")
    table.add_column("%", justify="right")
    ordered = list(MANDATORY_STATES) + sorted(s for s in states if s not in MANDATORY_STATES and states[s])
    for state in ordered:
        count = states.get(state, 0)
        pct = f"{(count / total * 100):.1f}" if total else "0.0"
        label = f"[bold]{styled(state)}[/bold]" if state in MANDATORY_STATES else styled(state)
        table.add_row(label, f"{count:,}", pct)
    table.add_section()
    table.add_row("[bold]Total[/bold]", f"[bold]{total:,}[/bold]", "100.0" if total else "0.0")
    console.print(table)


def ask_cve() -> str:
    while True:
        text = Prompt.ask("Enter a CVE (format [bold]YYYY-NNNNN[/bold], e.g. 2021-44228)")
        cve = parse_cve(text)
        if cve:
            return cve
        console.print("[red]Invalid format.[/red] Use YYYY-NNNN... (4-digit year, 4-7 digit index).")


def show_matches(matches: list[dict[str, Any]], policy_id: str, cve: str) -> None:
    table = Table(title=f"Rules referencing CVE-{cve}", header_style="bold cyan")
    table.add_column("#", justify="right")
    table.add_column("GID:SID")
    table.add_column("Rev", justify="right")
    table.add_column("Message", overflow="fold")
    table.add_column("State")
    table.add_column("Default")
    table.add_column("Set by")
    for i, r in enumerate(matches, 1):
        effective, default, override = rule_state(r, policy_id)
        table.add_row(
            str(i),
            f"{r.get('gid')}:{r.get('sid')}",
            str(r.get("revision", "")),
            r.get("msg", ""),
            f"[bold]{styled(effective)}[/bold]",
            styled(default),
            "override" if override else "default",
        )
    console.print(table)


def find_cve_rules(client: FMCClient, policy: dict[str, Any], cve: str) -> list[dict[str, Any]]:
    try:
        with console.status(f"Searching rules for CVE-{cve}..."):
            rules = client.search_policy_rules_by_cve(policy["id"], cve)
    except TooManyResultsError as exc:
        console.print(
            f"[red]Search aborted:[/red] {exc} This FMC probably ignores the 'cve:' filter, "
            "so the results cannot be trusted. No rules were changed."
        )
        return []
    # Keep only rules that explicitly reference this exact CVE (e.g. 2021-4422 must not match 2021-44228).
    matches = [r for r in rules if rule_matches_cve(r, cve)]
    ignored = len(rules) - len(matches)
    if not matches:
        console.print(f"[yellow]No rules referencing CVE-{cve} found in policy '{policy['name']}'.[/yellow]")
    if ignored:
        console.print(f"[dim]Ignored {ignored} rule(s) returned by FMC whose text does not reference CVE-{cve}.[/dim]")
    return sorted(matches, key=lambda r: (r.get("gid", 0), r.get("sid", 0)))


def select_rules(matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(matches) == 1:
        return matches
    choices = [str(i) for i in range(1, len(matches) + 1)] + ["all"]
    answer = Prompt.ask(
        f"Several rules match. Select a rule number (1-{len(matches)}) or [bold]all[/bold]",
        choices=choices,
        show_choices=False,
        default="all",
    )
    return matches if answer == "all" else [matches[int(answer) - 1]]


def ask_new_state() -> str | None:
    options = {
        "0": ("Don't change", None),
        "1": ("Alert", "ALERT"),
        "2": ("Block", "BLOCK"),
        "3": ("Disable", "DISABLE"),
        "4": ("Revert to default", "DEFAULT"),
    }
    for key, (label, _) in options.items():
        console.print(f"  [bold]{key}[/bold]) {label}")
    answer = Prompt.ask("Choose new state", choices=list(options), default="0", show_choices=False)
    return options[answer][1]


def confirm_change(policy: dict[str, Any], rules: list[dict[str, Any]], new_state: str) -> bool:
    if len(rules) == 1:
        return True
    question = f"Apply [bold]{new_state}[/bold] to {len(rules)} rules in policy '{policy['name']}'?"
    return Confirm.ask(question, default=False)


def apply_state(client: FMCClient, policy: dict[str, Any], rules: list[dict[str, Any]], new_state: str) -> None:
    result = Table(title="Change result", header_style="bold cyan")
    result.add_column("GID:SID")
    result.add_column("Before")
    result.add_column("After")
    result.add_column("Status")
    changed = 0
    for r in rules:
        before, _, _ = rule_state(r, policy["id"])
        try:
            updated = client.set_rule_state(r, policy, new_state)
            after, _, override = rule_state(updated, policy["id"])
            expected_ok = (override is None) if new_state == "DEFAULT" else (after == new_state)
            status = "[green]OK[/green]" if expected_ok else "[yellow]Unverified[/yellow]"
            changed += 1 if expected_ok else 0
            r.update(updated)
        except FMCError as exc:
            after, status = "-", f"[red]Failed: {exc}[/red]"
        result.add_row(f"{r.get('gid')}:{r.get('sid')}", styled(before), styled(after), status)
    console.print(result)
    if changed:
        console.print(
            "[yellow]Changes are saved on FMC but NOT deployed. "
            "Deploy the policy to your devices from the FMC UI when ready.[/yellow]"
        )


# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #
def run(client: FMCClient) -> None:
    while True:
        with console.status("Retrieving intrusion policies..."):
            policies = client.list_custom_intrusion_policies()
        if not policies:
            console.print("[yellow]No custom (non-default) intrusion policies found.[/yellow]")
            return

        policy = choose_policy(policies)
        if policy is None:
            return

        with console.status("Retrieving policy rule counts..."):
            details = client.get_policy_with_counts(policy["id"])
        policy = {**policy, **details}
        show_policy_summary(policy)

        cve = ask_cve()
        matches = find_cve_rules(client, policy, cve)
        if matches:
            show_matches(matches, policy["id"], cve)
            targets = select_rules(matches)
            new_state = ask_new_state()
            if new_state and confirm_change(policy, targets, new_state):
                apply_state(client, policy, targets, new_state)
            else:
                console.print("No changes made.")

        if not Confirm.ask("Start again with another policy / CVE?", default=True):
            return


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", default=".env", help="Path to the environment file (default: .env)")
    args = parser.parse_args()

    try:
        cfg = load_config(args.env_file)
        client = FMCClient(cfg)
        with console.status(f"Connecting to {cfg.fmc_type} FMC at {cfg.root_url}..."):
            client.connect()
        console.print(
            f"[green]Connected[/green] to {cfg.fmc_type} FMC [bold]{cfg.root_url}[/bold] "
            f"(domain: {client.domain_name})"
        )
        run(client)
    except FMCError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1
    except (KeyboardInterrupt, EOFError):
        console.print("\nInterrupted.")
        return 130
    console.print("Bye.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
