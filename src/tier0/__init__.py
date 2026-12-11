"""Tier0 — layered infrastructure vulnerability explorer.

Turn vulnerability exports (AWS Security Hub, etc.) into a self-contained,
interactive map of a client's infrastructure, where components are stacked by
exposure level (internet-exposed on top, internal at the bottom) and clicking a
component reveals its vulnerabilities sorted by severity.
"""

__version__ = "0.1.0"
