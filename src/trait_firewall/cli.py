"""tfw: Trait Firewall for self-hosted Flagsmith."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer
import yaml

from . import report
from .policy import Policy

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Find and stop personal data in self-hosted Flagsmith.")

DB = typer.Option(None, "--db", envvar="TFW_DATABASE_URL",
                  help="Flagsmith's Postgres URL (self-hosted). Reads what the API cannot show.")
POLICY = typer.Option(None, "--policy", "-p", envvar="TFW_POLICY", help="traits.policy.yaml")


def _fs():
    from .flagsmith import Flagsmith
    return Flagsmith()


def _row(*cols: object, widths=(34, 26, 12, 8, 8)) -> str:
    return "  ".join(str(c)[: w].ljust(w) for c, w in zip(cols, widths)).rstrip()


@app.command()
def scan(db: Optional[str] = DB,
         project: list[int] = typer.Option(None, help="Only these project ids"),
         html: Optional[Path] = typer.Option(None, help="Write an HTML report"),
         json_out: Optional[Path] = typer.Option(None, "--json", help="Write the findings as JSON"),
         write_policy: Optional[Path] = typer.Option(None, help="Write a suggested traits.policy.yaml"),
         health: bool = typer.Option(False, "--health", help="Mark affected features in Flagsmith's Feature Health"),
         report_url: Optional[str] = typer.Option(None, help="Link to the report, shown in Feature Health")):
    """Find personal data stored in Flagsmith."""
    from .scan import scan_api, scan_db
    res = scan_db(db) if db else scan_api(_fs(), project)
    data = res.to_dict()
    t = data["totals"]
    typer.echo(f"Scanned {res.target} ({data['mode']}): {t.get('identities', 0)} identities, "
               f"{t.get('traits', 0)} traits, {t.get('audit_entries', 0)} audit entries, "
               f"{t.get('experiment_events', 0)} experiment events")
    typer.echo(f"Personal data: {data['values_found']} values, {data['people_affected']} people. "
               f"{data['hidden_values']} of them sit where the dashboard does not show them.\n")
    if data["findings"]:
        rows: dict[tuple, list] = {}
        for f in data["findings"]:   # one line per place + key + kind, summed over environments
            k = (f["location_label"], f["key"], f["kind"] + ("?" if f["source"] == "key" else ""))
            r = rows.setdefault(k, [0, 0])
            r[0] += f["count"]
            r[1] += f["people"]
        typer.echo(_row("WHERE", "KEY", "KIND", "VALUES", "PEOPLE"))
        for (loc, key, kind), (n, ppl) in list(rows.items())[:25]:
            typer.echo(_row(loc, key, kind, n, ppl or "-"))
        if len(rows) > 25:
            typer.echo(f"... {len(rows) - 25} more rows (see --html or --json)")
    for n in data["notes"]:
        typer.echo(f"\nnote: {n}")
    if html:
        html.write_text(report.scan_html(data))
        typer.echo(f"\nreport: {html}")
    if json_out:
        json_out.write_text(json.dumps(data, indent=2, default=str))
    if write_policy:
        write_policy.write_text(suggest_policy(data))
        typer.echo(f"suggested policy: {write_policy}")
    if health:
        from .health import report_health
        pol = Policy.load(os.environ.get("TFW_POLICY")) if os.environ.get("TFW_POLICY") else None
        rows = report_health(_fs(), data, report_url, pol)
        bad = [r for r in rows if r["status"] == "unhealthy"]
        typer.echo(f"\nFeature Health in Flagsmith: {len(bad)} unhealthy, {len(rows) - len(bad)} healthy")
        for r in rows:
            typer.echo(f"  {r['status']:9} {r['feature']:20} {r['environment']}"
                       + (f"  ({r['problems']} problems)" if r["problems"] else "")
                       + ("" if r["http"] < 300 else f"  HTTP {r['http']}"))


def suggest_policy(data: dict) -> str:
    rules: dict[str, dict] = {}
    action_for = {
        "email": {"action": "derive", "using": "email_domain", "into": "email_domain"},
        "phone": {"action": "derive", "using": "phone_country", "into": "phone_country"},
        "birth_date": {"action": "derive", "using": "age_band", "into": "age_band"},
        "ip": {"action": "derive", "using": "ip_prefix", "into": "ip_prefix"},
        "name": {"action": "drop"}, "address": {"action": "drop"}, "national_id": {"action": "drop"},
        "card": {"action": "drop"}, "location": {"action": "transient"},
    }
    from .detect import key_kind
    ident = "keep"
    for f in data["findings"]:
        if f["location"] in ("trait", "event_traits") and f["key"] not in rules:
            # derive only when the key says what it holds; free text with an email inside is just kept out
            fits = f["source"] == "key" or key_kind(f["key"]) == f["kind"]
            rules[f["key"]] = dict(action_for.get(f["kind"], {"action": "transient"})) if fits else {"action": "transient"}
        if f["location"] == "identifier":
            ident = "hash_if_pii"
    doc = {"version": 1, "secret_env": "TFW_SECRET", "identifier": ident, "traits": rules,
           "default": "keep", "on_detect": "transient", "events": {"scrub_metadata": True}}
    head = ("# Suggested by `tfw scan`. Review before use.\n"
            "# keep | transient | drop | hash | derive (email_domain, phone_country, age_band, birth_year, ip_prefix)\n")
    return head + yaml.safe_dump(doc, sort_keys=False)


@app.command()
def check(policy: Optional[Path] = POLICY, project: list[int] = typer.Option(None),
          fix: bool = typer.Option(False, "--fix", help="Show the exact segment rewrites"),
          apply: bool = typer.Option(False, "--apply", help="With --fix: write the rewrites to Flagsmith")):
    """Show which segment rules the policy would break or change."""
    from .check import apply_fixes, check as run
    pol = Policy.load(policy)
    fs = _fs()
    issues = run(pol, fs, project)
    if not issues:
        typer.echo("No segment reads a trait this policy changes.")
        return
    order = {"breaks": 0, "pii": 1, "changes": 2}
    for i in sorted(issues, key=lambda x: order[x.level]):
        typer.echo(f"[{i.level.upper()}] segment '{i.segment}': {i.rule}\n    {i.message}")
        if i.suggestion:
            typer.echo(f"    -> {i.suggestion}")
    if fix:
        typer.echo("")
        lines = apply_fixes(fs, issues, apply)
        for line in lines or ["no exact rewrites available"]:
            typer.echo(line)
        if lines and not apply:
            typer.echo("Nothing changed. Read the plan, then run again with --apply.")
    raise typer.Exit(1 if any(i.level == "breaks" for i in issues) else 0)


@app.command()
def migrate(policy: Optional[Path] = POLICY, db: Optional[str] = DB,
            apply: bool = typer.Option(False, "--apply", help="Actually rewrite. Without it, only report.")):
    """Apply the policy to data stored before the firewall existed."""
    from .migrate import migrate as run
    pol = Policy.load(policy)
    r = run(pol, _fs(), dsn=db, apply=apply)
    typer.echo(f"{'MIGRATED' if apply else 'DRY RUN'}: {r.identities_checked} identities checked")
    typer.echo(f"  re-keyed to hashed identifier : {r.identities_rekeyed}")
    typer.echo(f"  cleaned in place              : {r.identities_cleaned}")
    typer.echo(f"  traits removed or replaced    : {r.traits_removed}")
    if apply:
        typer.echo(f"  identity overrides copied     : {r.overrides_copied}")
    for k, v in r.history.items():
        typer.echo(f"  {k:30}: {v}")
    if not db:
        typer.echo("  history (audit log, experiment events): not touched; self-hosted? add --db")
    for e in r.errors[:10]:
        typer.echo(f"  error: {e}")
    if not apply:
        typer.echo("Nothing changed. Run again with --apply.")


@app.command()
def proxy(policy: Optional[Path] = POLICY,
          upstream: str = typer.Option("http://localhost:8000", envvar="TFW_UPSTREAM", help="Flagsmith API URL"),
          port: int = typer.Option(8080, envvar="TFW_PORT"),
          store: str = typer.Option(".tfw/seen.sqlite", envvar="TFW_STORE", help="last-seen database")):
    """Run the firewall in front of Flagsmith. Point SDKs at it."""
    import uvicorn
    from .proxy import create_app
    pol = Policy.load(policy)
    typer.echo(f"trait firewall on :{port} -> {upstream}  (policy: {pol.source}; live view: /_tfw)")
    uvicorn.run(create_app(pol, upstream, store), host="0.0.0.0", port=port, log_level="warning")


@app.command()
def verify(users: Path = typer.Option(..., help="JSON or JSONL: {identifier, traits}"),
           env_key: str = typer.Option(..., envvar="TFW_ENV_KEY", help="Environment (client) key"),
           save_baseline: Optional[Path] = typer.Option(None, help="Record flags from Flagsmith now (before changes)"),
           baseline: Optional[Path] = typer.Option(None, help="Compare the firewall against this baseline"),
           flagsmith: str = typer.Option("http://localhost:8000", envvar="TFW_FLAGSMITH_URL"),
           firewall: str = typer.Option("http://localhost:8080", envvar="TFW_FIREWALL_URL"),
           no_stored: bool = typer.Option(False, help="Skip the stored-traits pass (it creates identities)")):
    """Prove the firewall keeps every user's flags the same."""
    from .verify import load_users, percentage_split_features, record_baseline, verify as run
    us = load_users(str(users))
    if save_baseline:
        data = record_baseline(us, env_key, flagsmith)
        save_baseline.write_text(json.dumps(data))
        typer.echo(f"baseline: flags for {len(data)} users recorded straight from Flagsmith (transient, nothing stored)")
        return
    if not baseline:
        raise typer.BadParameter("record one first with --save-baseline, before turning the firewall on")
    splits: set[str] = set()
    if os.environ.get("TFW_FLAGSMITH_TOKEN"):
        splits = percentage_split_features(_fs(), env_key)
    r = run(us, env_key, firewall, json.loads(baseline.read_text()), stored=not no_stored, split_features=splits)

    def show(label: str, same: int, same_ns: int, diff) -> None:
        typer.echo(f"  {label}: {same}/{r.users} identical"
                   + (f", {same_ns}/{r.users} identical apart from percentage splits" if splits and same_ns != same else ""))
        for k, v in diff.most_common():
            why = "percentage split: hashed identifier, new bucket once (expected)" if k in splits else "run `tfw check`"
            typer.echo(f"      {k}: {v} differ  ({why})")

    typer.echo(f"{r.users} users, compared with the baseline recorded before any change")
    show("traits sent with each request", r.remote_same, r._remote_same_ns, r.remote_diff)
    if not no_stored:
        show("later, from stored traits only", r.stored_same, r._stored_same_ns, r.stored_diff)
    bad = r.users - (r._stored_same_ns if not no_stored else r._remote_same_ns)
    raise typer.Exit(1 if bad else 0)


@app.command()
def erase(identifier: str, policy: Optional[Path] = POLICY, db: Optional[str] = DB,
          apply: bool = typer.Option(False, "--apply", help="Actually delete. Without it, only report."),
          receipt: Optional[Path] = typer.Option(None, help="Write the signed receipt (JSON)"),
          html: Optional[Path] = typer.Option(None, help="Write the receipt as HTML")):
    """Erase one person (right to erasure) and write a signed receipt."""
    from .erase import erase as run
    pol = Policy.load(policy)
    r = run(identifier, pol, _fs(), apply=apply, dsn=db)
    typer.echo(f"{'ERASED' if apply else 'DRY RUN'}  subject {r.subject_fingerprint}  request {r.request_id}")
    for s in r.steps:
        mark = "done" if s.done else ("-" if s.found == 0 else ("todo" if not apply else "!"))
        typer.echo(f"  {mark:5} {s.location:34} {s.where[:36]:36} found {s.found:<4} {s.action}"
                   + (f"  ({s.note})" if s.note else ""))
    data = {**r.body(), "signature": r.signature}
    if receipt:
        receipt.write_text(json.dumps(data, indent=2))
        typer.echo(f"receipt: {receipt}")
    if html:
        html.write_text(report.receipt_html(data))
        typer.echo(f"receipt (html): {html}")
    if not apply:
        typer.echo("Nothing changed. Run again with --apply to erase.")


@app.command("verify-receipt")
def verify_receipt_cmd(path: Path):
    """Check a receipt's signature (needs the same TFW_SECRET or TFW_RECEIPT_KEY)."""
    from .erase import verify_receipt
    key = (os.environ.get("TFW_RECEIPT_KEY") or os.environ.get("TFW_SECRET") or "").encode()
    ok = verify_receipt(json.loads(path.read_text()), key)
    typer.echo("signature OK" if ok else "signature does NOT match")
    raise typer.Exit(0 if ok else 1)


@app.command()
def retain(days: int = typer.Option(..., help="Delete identities not seen for this many days"),
           store: str = typer.Option(".tfw/seen.sqlite", envvar="TFW_STORE"),
           db: Optional[str] = DB,
           apply: bool = typer.Option(False, "--apply")):
    """Delete identities that have been idle for N days."""
    from .retain import retain as run
    rows = run(_fs(), days, store if Path(store).exists() else None, db, apply)
    for r in rows:
        typer.echo(f"{r.environment:40} {r.total:6} identities  {r.expired:6} idle > {days}d  "
                   f"{r.unknown:6} unknown age" + (f"  {r.deleted} deleted" if apply else ""))
    if not apply:
        typer.echo("Nothing changed. Run again with --apply to delete.")


if __name__ == "__main__":
    app()
