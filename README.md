<p align="center"><img src="docs/img/logo.svg" width="56" alt=""></p>

# Trait Firewall

Find the personal data in your self-hosted Flagsmith, keep new personal data out, and erase a person on request, without changing who sees which flag.

Built for **Toggle Wars** (WeMakeDevs x Flagsmith, Nov 2026), Track 03: Build on Open Source Flagsmith.

**Demo video (2:51):** [trait-firewall-demo.mp4](https://github.com/saurabh4269/trait-firewall/releases/download/v0.1.0/trait-firewall-demo.mp4) (release v0.1.0). Subtitles and the voice-only cut: see [`video/AUDIT.md`](video/AUDIT.md).

<p align="center"><img src="docs/img/flagsmith-unhealthy.png" width="860" alt="Flagsmith's own Features page: four features marked Unhealthy by Trait Firewall through Feature Health"></p>
<p align="center"><sub>Flagsmith's own dashboard, self-hosted. Trait Firewall marked these features Unhealthy through Feature Health because their segments read personal data.</sub></p>

## The problem (20 seconds)

Teams self-host Flagsmith to keep control of their users' data. Then the app calls `identify(email, {name, phone, age})` because targeting needs traits, and Flagsmith stores all of it, for every user, with no expiry.

We did this ourselves. In [Memories](https://github.com/saurabh4269/memories), our family video app, the elder-mode segment needed traits, so the app sent `name`, `role` and `language` for each family member (our test identity was `name=Nani, role=elder, language=hi-IN`). Nobody planned to keep that data. It was just the easy way to write the segment. A real family would have had real names and phone numbers in Flagsmith from day one.

The traits table is only the visible part. A read-only scan of a self-hosted Flagsmith database also finds personal data in places the dashboard does not show:

| Place | Table | Shown in the open source dashboard? |
|---|---|---|
| Identity identifiers (often an email) | `environments_identity` | yes |
| Identity traits | `environments_trait` | yes |
| Segment rules (`email IN a@x,b@y`) | `segments_condition` | yes |
| Old versions of segment rules | `segments_historicalcondition` | no |
| Experiment events: identifier, traits, metadata | `experimentation_sdkexperimentationevent` | no |
| Audit log text ("...for identity 'nani@example.com'") | `audit_auditlog` | no (0-day audit log on the free plan) |
| Raw flag evaluations, cohort memberships | `app_analytics_featureevaluationraw`, `cohorts_cohortmembership` | no |

Deleting an identity in the dashboard does not touch the last four.

## What it does

| Command | What it does |
|---|---|
| `tfw scan` | Finds personal data (email, phone, Aadhaar with checksum, PAN, card with Luhn check, IP, plus names, birth dates and addresses by trait name). API mode works on any Flagsmith. `--db` reads a self-hosted Postgres read-only and covers every table above. Writes an HTML report and a suggested policy. |
| `tfw proxy` | The firewall. A reverse proxy in front of Flagsmith's SDK API. It applies `traits.policy.yaml` to identify, traits and experiment event requests before Flagsmith sees them. Everything else passes through unchanged. |
| `tfw check` | Lists every segment rule the policy would break or change, and proposes exact rewrites on the stored traits. `--fix --apply` writes them. |
| `tfw migrate` | Applies the policy to data stored before the firewall existed: re-keys identities, keeps only allowed traits, copies identity overrides. With `--db` it also cleans experiment events, the audit log and rule history. |
| `tfw verify` | Records every test user's flags before any change, then proves they get the same flags through the firewall, both with traits sent on each request and from stored traits only. |
| `tfw scan --health` | Puts the findings inside Flagsmith: every feature whose segment reads personal data (or has personal data written into its rule) is marked **Unhealthy** through Flagsmith's Feature Health, with the reason. Fixed features turn healthy again. |
| `tfw erase` | Right to erasure for one person, in every environment, including the tables the API cannot reach. Writes a signed receipt that holds a fingerprint, never the identifier. |
| `tfw retain` | Deletes identities nobody has seen for N days. The proxy records last-seen times because Flagsmith keeps only `created_date`. |

Every command that changes data does nothing without `--apply`.

### Flagsmith runs the firewall, and shows its findings

We wanted Flagsmith to be the control panel, not just the thing we protect.

- **Flags control the firewall.** A `Platform` project in the same self-hosted Flagsmith holds `firewall_enforce` (off = monitor only, on = rewrite) and `firewall_policy` (the whole policy as remote config). The firewall reads them every 2 seconds. A policy change gets Flagsmith's own version history and diff. If Flagsmith cannot be reached, the last known state stays in force; before the first read, the firewall enforces.
- **Monitor before you enforce.** In monitor mode the original request goes through unchanged and the live view shows what *would* have been rewritten (orange). Flip `firewall_enforce` in the dashboard and the next request is rewritten (green).
- **Findings in Feature Health.** `tfw scan --health` uses Flagsmith's Webhook health provider. Flagsmith's dashboard then shows an Unhealthy badge on each affected feature, and the Health tab shows our reason and a link to the live view.
- **Flagsmith on Flagsmith.** The Feature Health UI in the open source dashboard is behind Flagsmith's own `feature_health` flag. Our compose file points the dashboard's `FLAGSMITH_ON_FLAGSMITH_API_KEY` at the same instance, so the dashboard reads its own flags from itself.

| Flagsmith controls the firewall | The reason, inside Flagsmith |
|---|---|
| <img src="docs/img/flagsmith-platform-flags.png" width="420" alt="Platform project with feature_health, firewall_enforce and firewall_policy flags"> | <img src="docs/img/flagsmith-health-tab.png" width="420" alt="Health tab of elder_mode: Segment elders_hindi reads trait age, stored as sent for 80 identities"> |

### The policy

```yaml
version: 1
identifier: hash_if_pii        # emails and phone numbers become an HMAC; "user-8f3a" passes through
traits:
  email: {action: derive, using: email_domain, into: email_domain}
  phone: {action: derive, using: phone_country, into: phone_country}
  age:   {action: derive, using: age_band, into: age_band}
  name:  drop
  city:  transient
default: keep
on_detect: transient           # an unknown trait whose value holds personal data is not stored
events: {scrub_metadata: true}
```

| Action | What reaches Flagsmith |
|---|---|
| `keep` | the value |
| `transient` | the value, with Flagsmith's own `transient: true`. Flagsmith evaluates it for this request and does not store it. |
| `drop` | nothing |
| `hash` | an HMAC of the value. `EQUAL` and `IN` rules still work on the hash. |
| `derive` | a coarse trait (`email_domain`, `phone_country`, `age_band`, `birth_year`, `ip_prefix`). The original goes along as transient, so rules on it still work in that request. |

The key idea: **Flagsmith already has the right primitive.** Transient traits and transient identities let a segment evaluate on a value without storing it. The firewall decides, per trait, when to use them, so app developers do not have to remember.

## How Flagsmith fits in

Flagsmith is the whole subject. The firewall speaks Flagsmith's SDK protocol (`/api/v1/identities/`, `/traits/`, `/traits/bulk/`, `/traits/increment-value/`, `/events`, and the deprecated `/identities/<id>/traits/<key>`). It uses the Admin API for scans, segment rewrites, overrides and deletes, and reads Flagsmith's own Postgres schema for the parts only a self-hoster can reach. Flagsmith also runs the firewall (`firewall_enforce`, `firewall_policy`) and shows its findings (Feature Health). Remove Flagsmith and there is nothing left to protect, nothing to control it and nowhere to report.

```mermaid
flowchart LR
  app["App + Flagsmith SDK<br/>api_url = firewall"] -->|identify, traits, events| fw["Trait Firewall<br/>traits.policy.yaml"]
  fw -->|policy applied:<br/>hashed id, coarse traits,<br/>transient originals| api["Self-hosted Flagsmith API"]
  api --> pg[("Flagsmith Postgres")]
  cli["tfw scan / check / migrate<br/>verify / erase / retain"] -->|Admin API| api
  cli -->|read-only scan,<br/>erase --db| pg
  api -.->|firewall_enforce,<br/>firewall_policy| fw
  cli -->|Feature Health webhook| api
```

## Run the demo (one command)

Needs Docker and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/saurabh4269/trait-firewall && cd trait-firewall
./demo/run.sh
```

It starts self-hosted Flagsmith (official images) plus the firewall, creates a demo project, and runs the whole story. The output from our run:

```
== 2. Scan: what personal data does Flagsmith hold?
Personal data: 522 values, 80 people. 191 of them sit where the dashboard does not show them.

== 5. Clean what is already stored
MIGRATED: 80 identities checked
  re-keyed to hashed identifier : 80
  traits removed or replaced    : 408
  identity overrides copied     : 1
  experiment events rewritten   : 80
  audit entries redacted        : 2
done  'elders_hindi': age GREATER_THAN_INCLUSIVE 60  ->  age_band IN 60_69,70_79,80_plus
done  'beta_families': email IN [3 values: 3 emails]  ->  $.identity.identifier IN [3 hashed values]
done  'memories_team': email CONTAINS @memories.family  ->  email_domain EQUAL memories.family

== 7. Verify: same flags for every user?
120 users, compared with the baseline recorded before any change
  traits sent with each request: 74/120 identical, 120/120 identical apart from percentage splits
      new_reel_editor: 46 differ  (percentage split: hashed identifier, new bucket once (expected))
  later, from stored traits only: 74/120 identical, 120/120 identical apart from percentage splits

== 8. A user asks to be forgotten
  done  identity + traits + overrides      Memories / Production    found 1    delete via Admin API  (5 traits)
  done  experiment events                  experimentation_sdk...   found 1    delete rows
signature OK

== 9. Scan again
Personal data: 0 values, 0 people.
```

Your numbers will be close but not identical. `TFW_SECRET` is random per clone, so the hashed identifiers fall into different rollout buckets, and the audit log count depends on timing. On a clean clone we got 523 values, 192 hidden, and 67/120 identical apart from the split.

Open `out/scan-before.html`, `out/scan-after.html`, `out/receipt.html`, and the live view at http://localhost:8080/_tfw.

**All users in the demo are simulated.** `demo/users.jsonl` comes from Faker (`en_IN`, fixed seed). The project mirrors how Memories used Flagsmith: elder mode for Hindi-speaking elders, a beta list, a staff segment and a 30% rollout.

| Before | After |
|---|---|
| <img src="docs/img/scan-before.png" width="420" alt="Scan report before: 522 personal values, 191 hidden from the dashboard"> | <img src="docs/img/scan-after.png" width="420" alt="Scan report after: 0 personal values"> |

<img src="docs/img/receipt.png" width="560" alt="Signed erasure receipt with each step and the tables it touched">

## Use it with your own Flagsmith

```bash
uv tool install git+https://github.com/saurabh4269/trait-firewall
export TFW_FLAGSMITH_URL=https://flags.example.com TFW_FLAGSMITH_TOKEN=<admin api key or user token>
export TFW_SECRET=$(openssl rand -hex 32)           # keep it: hashes and receipts depend on it

tfw scan --html report.html --write-policy traits.policy.yaml     # API mode, any Flagsmith
tfw scan --db postgresql://readonly@db/flagsmith --html report.html   # self-hosted: full scan
tfw verify --users test-users.jsonl --env-key <client key> --save-baseline baseline.json
tfw check -p traits.policy.yaml --fix                # read the plan
tfw proxy -p traits.policy.yaml --upstream https://flags.example.com --port 8080
# point your SDKs' api_url at the proxy, then:
tfw migrate -p traits.policy.yaml --db $DB --apply
tfw check -p traits.policy.yaml --fix --apply
tfw verify --users test-users.jsonl --env-key <client key> --baseline baseline.json
```

Or run the firewall as a container next to Flagsmith: see the `firewall` service in [`docker-compose.yml`](docker-compose.yml).

## Limits (honest list)

- **Local evaluation SDKs** evaluate on the server running your app and never send traits to Flagsmith, so there is nothing to filter. The firewall matters for remote evaluation, client-side SDKs, and experiment events.
- **Percentage splits:** hashing an identifier moves that user to a new bucket once. `check` and `verify` both say so. Use `identifier: keep` if your identifiers are already opaque ids.
- **Derived traits change rules.** `age >= 60` becomes `age_band IN 60_69,70_79,80_plus`. `check` rewrites exact cases only. If a threshold is not on a band edge, it tells you and changes nothing.
- **Detection is pattern-based.** Emails, phones, Aadhaar, PAN, cards and IPs are matched by value (with checksums where they exist). Names, addresses and birth dates are matched by trait name only. A name in a free-text trait is not caught.
- **`--db` writes** (migrate, erase) go straight to Flagsmith's tables. They are scoped to the columns listed above and run in one transaction, but take a backup first.
- **Edge identities** (Flagsmith SaaS with DynamoDB) work in API mode only.
- Tested against Flagsmith 2.295.x (`latest` on 29 Nov 2026).

## Development

```bash
uv sync && uv run pytest        # 36 tests: detectors, policy, check, receipts, and the proxy against a fake Flagsmith
```

Code map: [`detect.py`](src/trait_firewall/detect.py) (patterns, checksums), [`policy.py`](src/trait_firewall/policy.py), [`proxy.py`](src/trait_firewall/proxy.py), [`scan.py`](src/trait_firewall/scan.py), [`check.py`](src/trait_firewall/check.py), [`migrate.py`](src/trait_firewall/migrate.py), [`verify.py`](src/trait_firewall/verify.py), [`erase.py`](src/trait_firewall/erase.py), [`retain.py`](src/trait_firewall/retain.py).

## The demo video

Recorded with our `hackathon-demo-video` workflow: one continuous take on a real Mac, real Chrome and Terminal windows, recorded with Cap. Claude Code drove the mouse and keyboard through macOS input events (no browser automation clicks). The users are simulated (Faker). Parts are sped up and labelled on screen (SPED UP n×), the rest is real time. Narration, music and sound effects are AI-generated (ElevenLabs). Sources: [`video/take.mjs`](video/take.mjs) (the take), [`video/edl.json`](video/edl.json) (the edit), [`video/narration.json`](video/narration.json) (the script).

## AI use

Built with Claude Code (Anthropic's coding agent) as a pair programmer: research on Flagsmith's source and on other Toggle Wars entries, code, tests and this README. The demo video was recorded and edited by Claude Code with the same honesty rules (see above). Every number in this README comes from a real run of `demo/run.sh` against self-hosted Flagsmith on our machine. The demo users are generated by Faker.

## License

BSD-3-Clause, the same as Flagsmith.
