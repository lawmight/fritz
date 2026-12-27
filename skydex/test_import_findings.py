"""Unit tests for Skydex finding ids and verdict mapping."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from import_findings import (  # noqa: E402
    importer_owned_stale_source,
    map_verdict,
    normalize_findings,
    object_verdict,
    stable_search_id,
    unique_obj_id,
)


def test_stable_id_from_label():
    search = {
        "id": None,
        "label": "Daily Orcus triage, 27 Dec",
        "short_title": "Daily Orcus triage",
    }
    assert stable_search_id(search) == "X-daily-orcus-triage-27-dec"


def test_existing_ast_id_is_preserved():
    search = {"id": "AST-33", "label": "ignored"}
    assert stable_search_id(search) == "AST-33"


def test_normalize_findings_assigns_unique_ids():
    first = {
        "id": None,
        "label": "Daily Orcus triage, 27 Dec",
        "date": "2026-12-27",
        "short_title": "morning",
    }
    second = {
        "id": None,
        "label": "Daily Orcus triage, 27 Dec",
        "date": "2026-12-27",
        "short_title": "evening",
    }
    findings = normalize_findings([{"id": "AST-1", "label": "old"}, first, second])
    reversed_findings = normalize_findings(
        [{"id": "AST-1", "label": "old"}, second, first]
    )
    ids = {item["short_title"]: item["id"] for item in findings if item.get("short_title")}
    reversed_ids = {
        item["short_title"]: item["id"]
        for item in reversed_findings
        if item.get("short_title")
    }
    assert ids == reversed_ids
    assert ids["morning"] != ids["evening"]
    assert ids["morning"].startswith("X-daily-orcus-triage-27-dec-")
    assert ids["evening"].startswith("X-daily-orcus-triage-27-dec-")


def test_original_four_verdicts_are_unchanged():
    for verdict in ("NULL", "MARGINAL", "rejected", "benchmark recovered"):
        assert map_verdict(verdict) == verdict


def test_new_verdicts_map_onto_existing_four():
    assert map_verdict("TRIAGE") == "NULL"
    assert map_verdict("UNDETERMINED") == "MARGINAL"
    assert map_verdict("DATA INSUFFICIENT") == "NULL"
    assert map_verdict("LIKELY YOUNG SUPERNOVA") == "MARGINAL"
    assert map_verdict("RUNNING") == "NULL"
    assert map_verdict("pending") == "NULL"
    assert map_verdict("classified") == "MARGINAL"
    assert map_verdict("identified") == "MARGINAL"


def test_mixed_object_verdicts_are_mapped_per_source():
    search = {
        "verdict": "LIKELY DWARF NOVA (aqkt); UNRESOLVED (aqko)",
        "headline_result": (
            "AT 2026aqkt: ATLAS precovery on 17 Dec, 9 days before the Rubin "
            "report, and an earlier outburst around 14 Mar 2022, so likely a "
            "dwarf nova superoutburst. AT 2026aqko: nothing in ATLAS, data stop "
            "in September; unresolved."
        ),
        "summary": "",
        "points": [],
    }
    assert object_verdict(search, {"name": "AT 2026aqkt"}) == "MARGINAL"
    assert object_verdict(search, {"name": "AT 2026aqko"}) == "NULL"
    assert object_verdict(search, {"name": "AT 2026aqkz"}) == "NULL"
    shorter = {
        "verdict": "LIKELY DWARF NOVA (aqk); UNRESOLVED (aqko)",
        "headline_result": "",
        "summary": "",
        "points": [],
    }
    assert object_verdict(shorter, {"name": "AT 2026aqko"}) == "NULL"


def test_ast_source_ids_keep_compact_prefix():
    used: set[str] = set()
    assert unique_obj_id("AST-33", "Gaia DR4 1", used) == "AST33-gaia-dr4-1"
    assert unique_obj_id("X-daily-orcus-triage-27-dec", "AT 2026apsn", used) == (
        "X-daily-orcus-triage-27-dec-at-2026apsn"
    )


def test_stale_cleanup_requires_skydex_origin_for_x_sources():
    keep: set[str] = set()
    assert importer_owned_stale_source(
        {"id": "X-external", "origin": "manual"}, keep
    ) is False
    assert importer_owned_stale_source(
        {"id": "X-daily-orcus-triage-27-dec-at-2026apsn", "origin": "skydex:X-daily"},
        keep,
    ) is True
    assert importer_owned_stale_source({"id": "AST33-gaia-dr4-1"}, keep) is True
