# Tier0 — Infra Vulnerabilities Explorer

Turn a flat vulnerability export (e.g. **AWS Security Hub**) into a **self-contained,
interactive map of a client's infrastructure**. Components are stacked by **exposure
level** — internet-exposed on top, internal at the bottom — and clicking a component
reveals its vulnerabilities, most critical first.

- **Offline HTML** output — one file, no server, open it anywhere or hand it to a client.
- **Auto mode** gives you a diagram in seconds with zero configuration.
- An optional **infra YAML** refines components, levels and connections per deployment.
- **Environment filter** (PROD / Staging / QA / DEV) recomputes the view live.
- Exports in **Spanish or English** headers are both accepted.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

Drop one or more exports (`.tsv` / `.csv`) into `hallazgos/`, then:

```bash
# Auto mode — no config, instant overview
tier0 build --hallazgos hallazgos/ --out output/auto.html

# With an infra definition — refined boxes, levels, connections
tier0 build --infra infrastructure_yamls/prod.yaml --hallazgos hallazgos/ --out output/prod.html
```

Open the generated HTML in any browser.

### In the viewer
- **Click** a component → side panel with its vulnerabilities sorted CRITICAL→HIGH,
  deduplicated by CVE/title with the number of affected resources.
- **Environment** chips (top) filter which findings and counts are shown.
- **Export positions** → drag nodes to lay out the diagram, then download/copy the
  `pos:` blocks to paste back into the infra YAML (this is the "hybrid" drawing flow).
- **Theme** toggles light/dark; **Fit** recenters.
- Component cards show the **official AWS Architecture icons**, vendored in
  `viewer/icons/aws/<service>.svg` and inlined at build time (the HTML stays offline).
  To support a new service, drop its SVG there with the service key as file name.

## How binding works

Each finding points at a resource via its ARN. Tier0 decides which component (box) a
finding belongs to:

1. **Rules first.** Each `component` in the infra YAML has a `match`; findings are tested
   against the rules in order and the **first match wins**.
2. **Auto otherwise.** Unmatched findings are grouped automatically — by detected **app**
   (from the resource name, e.g. `facetec-prod-server` → `facetec`), or by
   `<service> fleet` for services whose ARNs are opaque IDs (**EC2**, **CloudFront**).
3. **Tags** are honored (`match: {tag: {Key: Value}}`) when the export includes them.

### EC2 note
EC2 instances are auto-scaled, so their instance IDs are opaque and ephemeral. Tier0
groups them into an **EC2 fleet** and **deduplicates findings by CVE**, counting the
distinct instances affected rather than listing throwaway instance IDs. To split the
fleet into real apps, re-export Security Hub **including resource tags**
(`aws:autoscaling:groupName`, `Name`, or an `app` tag) and bind with `match: {tag: {...}}`.

## Infra YAML

See [`infrastructure_yamls/prod.yaml`](infrastructure_yamls/prod.yaml). One deployment =
one client; organize files by environment/deployment (`prod.yaml`, `staging.yaml`, …).

```yaml
name: Valida — Production          # optional label for the diagram header
levels:                            # top (most exposed) → bottom (internal)
  - {id: internet, label: Internet-exposed}
  - {id: edge,     label: Edge / Load balancers}
  - {id: app,      label: Application / Compute}
  - {id: data,     label: Data}
  - {id: mgmt,     label: Management / Internal}
components:
  - id: facetec
    label: Facetec
    level: app
    match: {app: facetec}          # keys: account, account_id, service, app,
    pos: {x: 240, y: 300}          #       environment, arn_contains, title_contains, tag
connections:
  - [facetec, databases]
```

## Supported export headers

Columns are matched case/accent-insensitively, in Spanish or English:

| Field | Spanish | English |
|---|---|---|
| account | Nombre cuenta | Account name |
| account_id | ID cuenta | Account ID |
| region | Región | Region |
| severity | Severidad | Severity |
| title | Título | Title |
| product | Producto | Product |
| resource | Recurso | Resource / ARN |
| compliance | Conformidad | Compliance |
| first_observed | Primera detección | First observed |
| updated | Actualizado | Updated |
| tags | Etiquetas | Tags |

## Project layout

```
src/tier0/           core package (model, arn, parser, grouping, build, render, cli)
viewer/template.html Cytoscape.js viewer (the __TIER0_DATA__ placeholder is filled at build)
infrastructure_yamls/ per-deployment infra definitions
hallazgos/           exports go here (contents gitignored)
output/              generated HTML (gitignored)
tests/               pytest suite
```

## Tests

```bash
pytest
```
