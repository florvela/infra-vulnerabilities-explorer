"""Environment detection rules — EDIT THIS FILE to tune how PROD/Staging/QA/DEV
are inferred.

How it works:
  * ``ENVIRONMENT_RULES`` is checked in order; the first label whose keywords
    match the account name (or, as a fallback, the resource name) wins.
  * Matching is case-insensitive and uses WORD BOUNDARIES, so "dev" matches
    "valida-dev-web" but NOT "devops", and "-" counts as a separator.
  * To make an environment exact instead of guessed, map the account name or
    account ID straight to a label in ``ACCOUNT_ENVIRONMENT`` — that wins over
    the keyword rules.

You only edit the keyword lists / maps below; the regex is built from them in
arn.py, so no regex knowledge is needed.
"""
from __future__ import annotations

from typing import Dict, List, Set, Tuple

# (label, [keywords]) — order = priority. Add or remove words freely.
ENVIRONMENT_RULES: List[Tuple[str, List[str]]] = [
    ("PROD",    ["prod", "production", "prd"]),
    ("Staging", ["staging", "stage", "stg"]),
    ("QA",      ["qa", "quality"]),
    ("DEV",     ["dev", "development"]),
    ("TEST",    ["test", "sandbox", "demo"]),
]

# Explicit overrides: account NAME or account ID -> environment label.
# These take priority over the keyword rules above. Use them for accounts whose
# name does not contain an environment word (e.g. "Security Logs", "Valida").
# Example:
#   ACCOUNT_ENVIRONMENT = {
#       "003252303151": "PROD",
#       "Security Logs": "PROD",
#   }
ACCOUNT_ENVIRONMENT: Dict[str, str] = {}

# Returned when nothing matches.
UNKNOWN_ENVIRONMENT = "UNKNOWN"

# Flat set of all environment keywords, reused to strip env suffixes from app
# names (e.g. "facetec-prod-server" -> app "facetec"). Derived automatically.
ENV_KEYWORDS: Set[str] = {kw.lower() for _, kws in ENVIRONMENT_RULES for kw in kws}
