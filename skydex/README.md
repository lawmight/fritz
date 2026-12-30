# Skydex logbook

This directory turns a local Fritz (SkyPortal) instance into a durable logbook of
Skydex astronomy searches. The source of truth is [`findings.json`](findings.json).
[`import_findings.py`](import_findings.py) rebuilds the logbook from that file
through the SkyPortal REST API. Re-running the importer updates existing groups,
sources, comments, classifications, annotations, and tags instead of duplicating
them.

## Work since 23 Dec

`findings.json` now also holds the follow-up recorded on and after 23 Dec 2026: the
Gaia DR4 binary AST-28 follow-up, Orcus/ATLAS triage of fresh transients
(including AT 2026apax), and later nightly batches. The 27-28 Dec 2026 batch
records the 27 Dec evening Orcus addendum, the finished Gaia DR4
ellipsoidal-compact-companions hunt (NULL), the ATLAS check of that hunt's
shortlist, ZTF26acpcwkz vetting, the 28 Dec Orcus triage, and the 27-28 Dec
alert-stream triage. The 28-29 Dec 2026 batch records the AT 2026aqkt
precovery and history check, the mass-function check of four ellipsoidal SB1s
(NULL), the EP-01709323773 counterpart search (NULL), the ZTF DR25 day-one
pipeline stand-in test, the LVK IR1 kilonova pipeline dry run, Roman Program
1400 XMM-LSS lead vetting (rejected), the 29 Dec Orcus triage, AT 2026askj
vetting (UNDETERMINED), and the 29 Dec alert-stream triage. The 30 Dec 2026
batch records the 30 Dec Orcus triage (no pick) and the 30 Dec alert-stream
triage. The Gaia DR4 hunt
keeps its original id and is stored as NULL rather than as a second running
entry. Those later entries keep a human `label`. When `id` is null, the
importer assigns a stable id `X-<label-slug>`. If two null-id labels share a
slug, each id also includes a short content fingerprint so the assignment does
not depend on list order. Searches with no hunt stay in the parent `Skydex`
group only.

## What gets loaded

- A parent group named `Skydex`.
- One group per hunt, named `Skydex: <hunt>`. SkyPortal groups are not nested, so
  each hunt is a sibling group. Sources are saved to `Skydex` and, when the
  search names a hunt, to that hunt group.
- Local users on the instance are added to those groups so the debug-login
  account can open the logbook in the web UI.
- One source per searched object or candidate that has coordinates. Source ids
  are stable, for example `AST33-<name-slug>` or
  `X-<label-slug>-<name-slug>`.
- A comment on each source with the search id, verdict, one-line result, data
  used, and the agent link and branch when those fields exist.
- A `Skydex verdict` classification (`NULL`, `MARGINAL`, `rejected`, or
  `benchmark recovered`) plus a matching annotation and alphanumeric tag so the
  sources page can filter on the result. Later verdict strings are mapped onto
  those four classes; the original verdict stays in the comment.

Verdict mapping used for classification and tags:

| Recorded verdict | Classification |
| --- | --- |
| `NULL`, `MARGINAL`, `rejected`, `benchmark recovered` | unchanged |
| `TRIAGE`, `DATA INSUFFICIENT`, `UNRESOLVED`, `RUNNING`, `pending` | `NULL` |
| `UNDETERMINED`, `LIKELY YOUNG SUPERNOVA`, `LIKELY DWARF NOVA`, `classified`, `identified` | `MARGINAL` |
| Mixed strings such as `LIKELY DWARF NOVA (aqkt); UNRESOLVED (aqko)` | mapped per object from the parenthetical name token |
| `MIXED; hunt remains NULL` | `NULL` |

- Searches and named objects with no coordinates stay visible in the `Skydex`
  group description, the hunt-group description, and (when the search also has
  located objects) a note on the first source comment. Positions are never
  invented.

## Local import

Fritz must already be running on localhost. The importer never prints the API
token.

```bash
# From the repository root, after Fritz is healthy on port 5000:
./skydex/boot.sh
```

Or call the importer directly:

```bash
uv run skydex/import_findings.py --base-url http://127.0.0.1:5000
```

Token lookup order:

1. `--token`
2. `SKYPORTAL_TOKEN` or `FRITZ_TOKEN`
3. `--token-file` or `SKYPORTAL_TOKEN_FILE`
4. `/skyportal/.tokens.yaml` (localhost only)
5. The local Docker container file `/skyportal/.tokens.yaml` in `skyportal-web-1` (localhost only)

By default the importer refuses any base URL that is not localhost. A remote
URL also requires HTTPS and an explicit token. Local token files are not sent
to a remote host.

## Boot hook

[`boot.sh`](boot.sh) waits until Fritz answers on port 5000, then runs the
importer. The Cloud Agent environment start script should call it after the
existing Fritz health and seed steps:

```bash
./skydex/boot.sh
```

That rebuilds the logbook on every boot from the files in this repository, so a
VM reset does not lose the Skydex record.

## Pointing at fritz.science later

Do not run this against the real Fritz instance unless you intend to write
there. When you do, pass a different base URL and token, and opt in to a remote
host:

```bash
export SKYPORTAL_URL="https://fritz.science"
export SKYPORTAL_TOKEN="…"   # Fritz API token; do not commit or print it
uv run skydex/import_findings.py \
  --base-url "$SKYPORTAL_URL" \
  --allow-remote
```

`--allow-remote` is required for any non-localhost URL, and that URL must use
HTTPS. Pass the remote token explicitly; the importer will not reuse a local
token file or the local Docker token. Use a token that can create groups,
upload sources, comment, classify, annotate, and manage tags. On localhost the
importer also adds the instance's existing users to the Skydex groups so the
debug-login account can open the logbook. Remote imports do not add users.

## Filtering in the UI

- Group `Skydex` lists every located Skydex source.
- Hunt groups such as `Skydex: kilonovae-in-tess` list that hunt only.
- On the Sources page, filter classifications by taxonomy `Skydex verdict` and
  class `NULL`, `MARGINAL`, `rejected`, or `benchmark recovered`.
- Annotation origin `skydex` stores `search_id`, `hunt`, `verdict` (mapped
  class), and `search_verdict` (original recorded verdict).
