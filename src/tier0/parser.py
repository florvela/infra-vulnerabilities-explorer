"""Read vulnerability exports (TSV/CSV) into normalized Findings.

Header names are accepted in Spanish or English (and are matched
case/accent-insensitively), so the same code ingests either locale of an
AWS Security Hub export.
"""
from __future__ import annotations

import csv
import glob
import os
import unicodedata
from typing import Dict, Iterable, List, Optional

from tier0.arn import enrich_finding
from tier0.model import Finding, normalize_severity

# Model field -> accepted header spellings (Spanish and English).
_HEADER_ALIASES: Dict[str, List[str]] = {
    "account": ["Nombre cuenta", "Cuenta", "Account name", "Account"],
    "account_id": ["ID cuenta", "Account ID", "AccountId"],
    "region": ["Región", "Region"],
    "severity": ["Severidad", "Severity"],
    "title": ["Título", "Title", "Finding title"],
    "product": ["Producto", "Product", "Product name"],
    "resource": ["Recurso", "Resource", "Resource ARN", "ARN"],
    "compliance": ["Conformidad", "Compliance", "Compliance status", "Estado"],
    "first_observed": [
        "Primera detección",
        "First observed",
        "First detected",
        "First seen",
    ],
    "updated": ["Actualizado", "Updated", "Last updated", "Updated at"],
    "tags": ["Etiquetas", "Tags"],
    "description": ["Descripción", "Description"],
    "remediation": [
        "Remediación",
        "Remediation",
        "Recommendation",
        "Remediation recommendation",
        "Remediation text",
    ],
    "remediation_url": [
        "URL de remediación",
        "Remediation URL",
        "Recommendation URL",
        "Remediation link",
    ],
}


def _norm_header(header: str) -> str:
    """Lower-case, strip accents and collapse whitespace."""
    h = unicodedata.normalize("NFKD", header or "")
    h = h.encode("ascii", "ignore").decode("ascii")
    return " ".join(h.strip().lower().split())


# Normalized header -> model field.
_FIELD_BY_HEADER: Dict[str, str] = {}
for _field, _names in _HEADER_ALIASES.items():
    for _name in _names:
        _FIELD_BY_HEADER[_norm_header(_name)] = _field


def _sniff_delimiter(path: str, sample_line: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".tsv":
        return "\t"
    if ext == ".csv":
        return ","
    # Fall back to whichever appears more on the header line.
    return "\t" if sample_line.count("\t") >= sample_line.count(",") else ","


def _parse_tags(raw: str) -> Optional[Dict[str, str]]:
    """Best-effort parse of a tags cell. Supports JSON-ish and k=v,k=v."""
    raw = (raw or "").strip()
    if not raw:
        return None
    tags: Dict[str, str] = {}
    # k=v pairs separated by comma / semicolon
    for part in raw.replace(";", ",").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
        elif ":" in part:
            k, v = part.split(":", 1)
        else:
            continue
        k, v = k.strip().strip('"{}'), v.strip().strip('"{}')
        if k:
            tags[k] = v
    return tags or {"_raw": raw}


def load_file(path: str) -> List[Finding]:
    """Parse a single TSV/CSV export into enriched Findings."""
    findings: List[Finding] = []
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        first_line = fh.readline()
        fh.seek(0)
        delimiter = _sniff_delimiter(path, first_line)
        reader = csv.DictReader(fh, delimiter=delimiter)
        if not reader.fieldnames:
            return findings

        # Map this file's headers to model fields.
        col_to_field = {}
        for col in reader.fieldnames:
            field = _FIELD_BY_HEADER.get(_norm_header(col))
            if field:
                col_to_field[col] = field

        for row in reader:
            values: Dict[str, str] = {}
            for col, field in col_to_field.items():
                values[field] = (row.get(col) or "").strip()
            if not any(values.values()):
                continue
            tags = _parse_tags(values.get("tags", "")) if "tags" in values else None
            finding = Finding(
                account=values.get("account", ""),
                account_id=values.get("account_id", ""),
                region=values.get("region", ""),
                severity=normalize_severity(values.get("severity", "")),
                title=values.get("title", ""),
                product=values.get("product", ""),
                resource=values.get("resource", ""),
                compliance=values.get("compliance", ""),
                first_observed=values.get("first_observed", ""),
                updated=values.get("updated", ""),
                tags=tags,
                description=values.get("description", ""),
                remediation=values.get("remediation", ""),
                remediation_url=values.get("remediation_url", ""),
            )
            findings.append(enrich_finding(finding))
    return findings


def discover_files(path: str) -> List[str]:
    """Return the export files under a directory (or the file itself)."""
    if os.path.isdir(path):
        files: List[str] = []
        for pattern in ("*.tsv", "*.csv"):
            files.extend(glob.glob(os.path.join(path, pattern)))
        return sorted(files)
    return [path]


def load_findings(paths: Iterable[str]) -> List[Finding]:
    """Load and concatenate findings from one or more files/directories."""
    findings: List[Finding] = []
    for p in paths:
        for f in discover_files(p):
            findings.extend(load_file(f))
    return findings
