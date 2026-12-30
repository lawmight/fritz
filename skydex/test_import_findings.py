"""Unit tests for Skydex finding ids and verdict mapping."""

from __future__ import annotations

import json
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
    ids = {
        item["short_title"]: item["id"] for item in findings if item.get("short_title")
    }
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
    assert map_verdict("LIKELY DWARF NOVA") == "MARGINAL"
    assert map_verdict("RUNNING") == "NULL"
    assert map_verdict("pending") == "NULL"
    assert map_verdict("classified") == "MARGINAL"
    assert map_verdict("identified") == "MARGINAL"
    assert map_verdict("MIXED; hunt remains NULL") == "NULL"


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
    assert (
        importer_owned_stale_source({"id": "X-external", "origin": "manual"}, keep)
        is False
    )
    assert (
        importer_owned_stale_source(
            {
                "id": "X-daily-orcus-triage-27-dec-at-2026apsn",
                "origin": "skydex:X-daily",
            },
            keep,
        )
        is True
    )
    assert importer_owned_stale_source({"id": "AST33-gaia-dr4-1"}, keep) is True


def test_atlas_shortlist_mixed_verdict_stays_null_for_each_source():
    search = {
        "verdict": "MIXED; hunt remains NULL",
        "headline_result": (
            "Four other targets show a stable double wave at P/2 in phase with "
            "t0 (4273834755542984448, the clearest). That shows a tidally "
            "distorted star in a binary, not a compact companion."
        ),
        "summary": (
            "Per-target verdicts: 4273834755542984448 DETECTED; "
            "2935020056974805760 MARGINAL (only o significant)."
        ),
        "points": [],
    }
    assert object_verdict(search, {"name": "Gaia DR4 4273834755542984448"}) == "NULL"
    assert object_verdict(search, {"name": "Gaia DR4 2935020056974805760"}) == "NULL"
    assert object_verdict(search, {"name": "Gaia DR4 5594541008687434112"}) == "NULL"


def test_logbook_records_27_28_dec_batch_and_finished_gaia_hunt():
    findings = normalize_findings(
        json.loads((Path(__file__).resolve().parent / "findings.json").read_text())
    )
    by_id = {item["id"]: item for item in findings}
    ids = [item["id"] for item in findings]
    assert len(ids) == len(set(ids))
    assert all("replaces_running_entry" not in item for item in findings)

    hunt = by_id["X-gaia-dr4-hunt-ellipsoidal-compact-companions-cloud-agent"]
    assert hunt["verdict"] == "NULL"
    assert hunt["label"] == "Gaia DR4 hunt ellipsoidal-compact-companions (cloud agent)"
    assert "No result yet" not in (hunt.get("headline_result") or "")
    assert len(hunt.get("points") or []) == 10

    expected = {
        "X-daily-orcus-triage-27-dec-evening-addendum": "TRIAGE",
        "X-atlas-forced-photometry-of-the-10-gaia-dr4-ellipsoidal-shortlist-candidates": (
            "MIXED; hunt remains NULL"
        ),
        "X-ztf26acpcwkz-vetting-cloud-agent-young-nuclear-tde-candidate": "UNDETERMINED",
        "X-daily-orcus-triage-28-dec": "TRIAGE",
        "X-alert-stream-triage-27-28-dec": "TRIAGE",
    }
    for search_id, verdict in expected.items():
        assert by_id[search_id]["verdict"] == verdict
        assert stable_search_id({"id": None, "label": by_id[search_id]["label"]}) == (
            search_id
        )


def test_logbook_records_28_29_dec_batch_with_null_ids():
    raw = json.loads((Path(__file__).resolve().parent / "findings.json").read_text())
    findings = normalize_findings(raw)
    by_id = {item["id"]: item for item in findings}
    ids = [item["id"] for item in findings]
    assert len(ids) == len(set(ids))

    expected = {
        "AT 2026aqkt precovery and history check": (
            "X-at-2026aqkt-precovery-and-history-check",
            "LIKELY DWARF NOVA",
            "MARGINAL",
        ),
        "Ellipsoidal amplitude versus Gaia DR4 mass function, four ATLAS double-wave SB1s": (
            "X-ellipsoidal-amplitude-versus-gaia-dr4-mass-function-four-atlas-double-wave-sb1s",
            "NULL",
            "NULL",
        ),
        "EP-01709323773 counterpart search": (
            "X-ep-01709323773-counterpart-search",
            "NULL",
            "NULL",
        ),
        "ZTF DR25 day-one pipeline stand-in test": (
            "X-ztf-dr25-day-one-pipeline-stand-in-test",
            "NULL",
            "NULL",
        ),
        "LVK IR1 kilonova follow-up pipeline dry run": (
            "X-lvk-ir1-kilonova-follow-up-pipeline-dry-run",
            "NULL",
            "NULL",
        ),
        "Roman Program 1400 XMM-LSS lead vetting": (
            "X-roman-program-1400-xmm-lss-lead-vetting",
            "rejected",
            "rejected",
        ),
        "Daily Orcus triage, 29 Dec": (
            "X-daily-orcus-triage-29-dec",
            "TRIAGE",
            "NULL",
        ),
        "AT 2026askj vetting (cloud agent), young fast riser": (
            "X-at-2026askj-vetting-cloud-agent-young-fast-riser",
            "UNDETERMINED",
            "MARGINAL",
        ),
        "Alert-stream triage, 29 Dec": (
            "X-alert-stream-triage-29-dec",
            "TRIAGE",
            "NULL",
        ),
    }
    raw_by_label = {item.get("label"): item for item in raw if item.get("label")}
    for label, (search_id, verdict, mapped) in expected.items():
        stored = raw_by_label[label]
        assert stored["id"] is None
        assert stored["verdict"] == verdict
        assert by_id[search_id]["label"] == label
        assert by_id[search_id]["verdict"] == verdict
        assert stable_search_id({"id": None, "label": label}) == search_id
        assert map_verdict(verdict) == mapped


def test_logbook_records_30_dec_batch_with_null_ids():
    raw = json.loads((Path(__file__).resolve().parent / "findings.json").read_text())
    findings = normalize_findings(raw)
    by_id = {item["id"]: item for item in findings}
    ids = [item["id"] for item in findings]
    assert len(ids) == len(set(ids))

    expected = {
        "Daily Orcus triage, 30 Dec": (
            "X-daily-orcus-triage-30-dec",
            "TRIAGE",
            "NULL",
        ),
        "Alert-stream triage, 30 Dec": (
            "X-alert-stream-triage-30-dec",
            "TRIAGE",
            "NULL",
        ),
    }
    raw_by_label = {item.get("label"): item for item in raw if item.get("label")}
    for label, (search_id, verdict, mapped) in expected.items():
        stored = raw_by_label[label]
        assert stored["id"] is None
        assert stored["verdict"] == verdict
        assert by_id[search_id]["label"] == label
        assert by_id[search_id]["verdict"] == verdict
        assert stable_search_id({"id": None, "label": label}) == search_id
        assert map_verdict(verdict) == mapped
