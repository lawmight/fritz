"""Load Skydex findings into a SkyPortal/Fritz instance via the REST API."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

PARENT_GROUP = "Skydex"
TAXONOMY_NAME = "Skydex verdict"
TAXONOMY_VERSION = "1.0"
ANNOTATION_ORIGIN = "skydex"
CLASSIFICATION_ORIGIN = "skydex"
COMMENT_MARKER = "[skydex:{search_id}]"
VERDICTS = ("NULL", "MARGINAL", "rejected", "benchmark recovered")
TAG_FOR_VERDICT = {
    "NULL": "SkydexNULL",
    "MARGINAL": "SkydexMARGINAL",
    "rejected": "SkydexRejected",
    "benchmark recovered": "SkydexBenchmarkRecovered",
}
# SkyPortal rejects taxonomy hierarchy edits, so later verdict strings map
# onto the original four classes. Original wording stays on comments.
VERDICT_ALIASES = {
    "null": "NULL",
    "marginal": "MARGINAL",
    "rejected": "rejected",
    "benchmark recovered": "benchmark recovered",
    "triage": "NULL",
    "undetermined": "MARGINAL",
    "data insufficient": "NULL",
    "likely young supernova": "MARGINAL",
    "likely dwarf nova": "MARGINAL",
    "unresolved": "NULL",
    "running": "NULL",
    "pending": "NULL",
    "classified": "MARGINAL",
    "identified": "MARGINAL",
}
DEFAULT_FINDINGS = Path(__file__).resolve().parent / "findings.json"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ApiError(RuntimeError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError(f"refusing redirect from {req.full_url} to {newurl}")


_OPENER = build_opener(_NoRedirect)


class SkyPortal:
    def __init__(self, base_url: str, token: str, timeout: float = 60.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        ok: tuple[int, ...] = (200,),
    ) -> Any:
        url = f"{self.base_url}/api/{path.lstrip('/')}"
        if params:
            url = f"{url}?{urlencode(params, doseq=True)}"
        body = None if data is None else json.dumps(data).encode()
        headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(url, data=body, headers=headers, method=method)
        last_error: Exception | None = None
        for attempt in range(4):
            try:
                with _OPENER.open(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    status = resp.status
            except HTTPError as exc:
                raw = exc.read()
                status = exc.code
                payload = _decode(raw)
                if status in ok:
                    return payload
                if status in {429, 500, 502, 503, 504} and attempt < 3:
                    time.sleep(2**attempt)
                    last_error = ApiError(
                        f"{method} /api/{path} -> {status}: {_message(payload)}"
                    )
                    continue
                raise ApiError(
                    f"{method} /api/{path} -> {status}: {_message(payload)}"
                ) from None
            except URLError as exc:
                if attempt < 3:
                    time.sleep(2**attempt)
                    last_error = ApiError(f"{method} /api/{path} failed: {exc.reason}")
                    continue
                raise ApiError(f"{method} /api/{path} failed: {exc.reason}") from None
            payload = _decode(raw)
            if status not in ok:
                raise ApiError(f"{method} /api/{path} -> {status}: {_message(payload)}")
            return payload
        raise last_error or ApiError(f"{method} /api/{path} failed")


def _decode(raw: bytes) -> Any:
    if not raw:
        return {}
    try:
        return json.loads(raw.decode())
    except json.JSONDecodeError:
        return {"message": raw.decode(errors="replace")}


def _message(payload: Any) -> str:
    if isinstance(payload, dict):
        return str(payload.get("message") or payload)
    return str(payload)


def slugify(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value)
    ascii_text = normalized.encode("ascii", "ignore").decode()
    slug = re.sub(r"[^A-Za-z0-9]+", "-", ascii_text).strip("-").lower()
    return slug or "unnamed"


def search_prefix(search_id: str) -> str:
    return search_id.replace("-", "")


def search_fingerprint(search: dict[str, Any]) -> str:
    blob = "|".join(
        str(search.get(key) or "")
        for key in ("label", "date", "short_title", "headline_result", "summary")
    )
    return hashlib.sha1(blob.encode()).hexdigest()[:8]


def stable_search_id(
    search: dict[str, Any],
    used: set[str] | None = None,
    *,
    colliding_slugs: set[str] | None = None,
) -> str:
    existing = search.get("id")
    if existing:
        search_id = str(existing)
    else:
        label = str(search.get("label") or search.get("short_title") or "unnamed")
        slug = slugify(label)
        search_id = f"X-{slug}"
        if colliding_slugs and slug in colliding_slugs:
            search_id = f"{search_id}-{search_fingerprint(search)}"
    if used is None:
        return search_id
    candidate = search_id
    n = 2
    while candidate in used:
        candidate = f"{search_id}-{n}"
        n += 1
    used.add(candidate)
    return candidate


def normalize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    used: set[str] = set()
    normalized: list[dict[str, Any]] = []
    slug_counts: dict[str, int] = {}
    for raw in findings:
        search = dict(raw)
        if search.get("id"):
            used.add(str(search["id"]))
        else:
            label = str(search.get("label") or search.get("short_title") or "unnamed")
            slug = slugify(label)
            slug_counts[slug] = slug_counts.get(slug, 0) + 1
        normalized.append(search)
    colliding = {slug for slug, count in slug_counts.items() if count > 1}
    for search in normalized:
        if search.get("id"):
            search["id"] = str(search["id"])
            continue
        search["id"] = stable_search_id(search, used, colliding_slugs=colliding)
    return normalized


def map_verdict(verdict: Any) -> str:
    raw = str(verdict or "NULL").strip()
    if raw in VERDICTS:
        return raw
    mapped = VERDICT_ALIASES.get(raw.lower())
    if mapped:
        return mapped
    clauses = [part.strip() for part in raw.split(";") if part.strip()]
    if len(clauses) > 1:
        mapped_clauses = [
            map_verdict(re.sub(r"\s*\([^)]*\)\s*$", "", clause)) for clause in clauses
        ]
        if "rejected" in mapped_clauses:
            return "rejected"
        if "benchmark recovered" in mapped_clauses:
            return "benchmark recovered"
        if "MARGINAL" in mapped_clauses:
            return "MARGINAL"
        return "NULL"
    return "NULL"


def object_clause_verdict(search_verdict: str, item: dict[str, Any]) -> str | None:
    name = str(item.get("name") or "").strip().lower()
    if not name or ";" not in search_verdict:
        return None
    for clause in search_verdict.split(";"):
        clause = clause.strip()
        match = re.search(r"\(([^)]+)\)\s*$", clause)
        token = (match.group(1) if match else "").strip().lower()
        label = re.sub(r"\s*\([^)]*\)\s*$", "", clause).strip()
        if token and name.endswith(token):
            return map_verdict(label)
        if label and label.lower() in name:
            return map_verdict(label)
    return None


def hunt_group_name(hunt: str) -> str:
    return f"Skydex: {hunt}"


def load_token(
    explicit: str | None, token_file: str | None, *, allow_local_fallback: bool
) -> str:
    if explicit:
        return explicit.strip()
    env_token = os.environ.get("SKYPORTAL_TOKEN") or os.environ.get("FRITZ_TOKEN")
    if env_token:
        return env_token.strip()
    if token_file or os.environ.get("SKYPORTAL_TOKEN_FILE"):
        path = Path(token_file or os.environ["SKYPORTAL_TOKEN_FILE"])
        if path.is_file():
            return _token_from_file(path)
        raise SystemExit(f"Token file not found: {path}")
    if not allow_local_fallback:
        raise SystemExit(
            "Remote imports need an explicit token via --token, --token-file, "
            "SKYPORTAL_TOKEN, or FRITZ_TOKEN."
        )
    path = Path("/skyportal/.tokens.yaml")
    if path.is_file():
        return _token_from_file(path)
    docker_token = _token_from_local_container()
    if docker_token:
        return docker_token
    raise SystemExit(
        "No API token found. Set SKYPORTAL_TOKEN, pass --token, or --token-file."
    )


def _token_from_file(path: Path) -> str:
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line.split()[-1]
    raise SystemExit(f"No token found in {path}")


def _token_from_local_container() -> str | None:
    tokens_path = Path("/skyportal/.tokens.yaml")
    if tokens_path.is_file():
        return None
    try:
        import subprocess

        raw = subprocess.check_output(
            ["docker", "exec", "skyportal-web-1", "cat", "/skyportal/.tokens.yaml"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except Exception:
        try:
            import subprocess

            raw = subprocess.check_output(
                [
                    "sudo",
                    "docker",
                    "exec",
                    "skyportal-web-1",
                    "cat",
                    "/skyportal/.tokens.yaml",
                ],
                stderr=subprocess.DEVNULL,
                text=True,
            )
        except Exception:
            return None
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line.split()[-1]
    return None


def is_local_url(base_url: str) -> bool:
    host = (urlparse(base_url).hostname or "").lower()
    return host in LOCAL_HOSTS


def assert_safe_base_url(base_url: str, allow_remote: bool) -> None:
    try:
        parsed = urlparse(base_url)
        port = parsed.port
    except ValueError:
        raise SystemExit("Refusing base URL with an invalid host or port.") from None
    if parsed.username or parsed.password:
        raise SystemExit("Refusing base URL with credentials.")
    if "?" in base_url or "#" in base_url:
        raise SystemExit("Refusing base URL with a query string or fragment.")
    if parsed.netloc.endswith(":"):
        raise SystemExit("Refusing base URL with an invalid port.")
    if port is not None and not 1 <= port <= 65535:
        raise SystemExit("Refusing base URL with an invalid port.")
    host = (parsed.hostname or "").lower()
    if host in LOCAL_HOSTS:
        return
    # The URL is safe to print only after credentials have been rejected.
    if not allow_remote:
        raise SystemExit(
            f"Refusing non-local base URL {base_url!r}. "
            "Pass --allow-remote to import into another Fritz instance."
        )
    if parsed.scheme != "https":
        raise SystemExit(
            f"Refusing non-local base URL {base_url!r} without HTTPS."
        )


def agent_link(search: dict[str, Any]) -> str | None:
    if search.get("agent_url"):
        return str(search["agent_url"])
    agent = search.get("agent")
    if agent:
        agent = str(agent)
        if agent.startswith("http"):
            return agent
        return f"https://cursor.com/agents/{agent}"
    return None


def one_line_result(search: dict[str, Any]) -> str:
    headline = (search.get("headline_result") or "").strip()
    summary = (search.get("summary") or "").strip()
    if headline and headline.lower() != "still running.":
        return headline
    return summary or headline or "(no headline result)"


def has_coords(item: dict[str, Any]) -> bool:
    return item.get("ra_deg") is not None and item.get("dec_deg") is not None


def object_verdict(search: dict[str, Any], item: dict[str, Any]) -> str:
    note = " ".join(
        str(item.get(key) or "") for key in ("note", "name", "description")
    ).lower()
    if any(word in note for word in ("rejected", "false positive", "false trigger", "died")):
        return "rejected"
    if "recovered" in note:
        return "benchmark recovered"
    clause = object_clause_verdict(str(search.get("verdict") or ""), item)
    if clause:
        return clause
    name = str(item.get("name") or "").strip()
    blob = f"{search.get('headline_result') or ''} {search.get('summary') or ''}"
    for sentence in re.split(r"[.;]", blob):
        sentence_l = sentence.lower()
        if not name or name.lower() not in sentence_l:
            continue
        if any(word in sentence_l for word in ("false positive", "false trigger", "died", "rejected")):
            return "rejected"
        if re.search(r"\brecover", sentence_l) or re.search(r"\bseen\b", sentence_l):
            return "benchmark recovered"
    points = [
        p
        for p in (search.get("points") or [])
        if isinstance(p, dict) and has_coords(p)
    ]
    headline = (search.get("headline_result") or "").lower()
    counted = re.search(r"recovered (\d+) known", headline)
    if (
        counted
        and item.get("_kind") == "points"
        and int(counted.group(1)) == len(points)
    ):
        return "benchmark recovered"
    if ";" in str(search.get("verdict") or ""):
        return "NULL"
    return map_verdict(search.get("verdict"))


def collect_coord_items(search: dict[str, Any]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for kind in ("points", "extra_points", "objects"):
        for raw in search.get(kind) or []:
            if not isinstance(raw, dict):
                continue
            name = str(raw.get("name") or "unnamed")
            key = name.strip().lower()
            if key not in merged:
                item = dict(raw)
                item["_kind"] = kind
                merged[key] = item
                order.append(key)
                continue
            existing = merged[key]
            if raw.get("note") and not existing.get("note"):
                existing["note"] = raw["note"]
            if has_coords(raw) and not has_coords(existing):
                existing["ra_deg"] = raw["ra_deg"]
                existing["dec_deg"] = raw["dec_deg"]
                if raw.get("coord_source"):
                    existing["coord_source"] = raw["coord_source"]
    return [merged[key] for key in order if has_coords(merged[key])]


def collect_unlocated(search: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    located_names = {
        str(item.get("name") or "").strip().lower()
        for item in collect_coord_items(search)
    }
    for kind in ("points", "extra_points", "objects"):
        for raw in search.get(kind) or []:
            if not isinstance(raw, dict):
                continue
            name = str(raw.get("name") or "unnamed")
            if has_coords(raw) or name.strip().lower() in located_names:
                continue
            note = raw.get("note")
            lines.append(f"{name}" + (f" — {note}" if note else "") + " (no coordinates)")
    for region in search.get("regions") or []:
        if not isinstance(region, dict):
            continue
        desc = region.get("description") or "region"
        bounds = []
        for key in ("ra_min", "ra_max", "dec_min", "dec_max", "center_ra", "center_dec"):
            if region.get(key) is not None:
                bounds.append(f"{key}={region[key]}")
        extra = f" [{', '.join(bounds)}]" if bounds else " (no coordinates)"
        lines.append(f"Region: {desc}{extra}")
    if not collect_coord_items(search) and not lines:
        fp = search.get("footprint_type") or "unknown"
        lines.append(f"Search footprint is {fp}; no object coordinates were recorded.")
    return lines


def comment_text(
    search: dict[str, Any],
    *,
    obj_name: str | None = None,
    obj_note: str | None = None,
    extra_lines: list[str] | None = None,
) -> str:
    marker = COMMENT_MARKER.format(search_id=search["id"])
    lines = [
        marker,
        f"Search: {search['id']} {search.get('short_title') or ''}".strip(),
        f"Hunt: {search.get('hunt') or 'n/a'}",
        f"Verdict: {search.get('verdict')}",
        f"Result: {one_line_result(search)}",
        f"Data: {search.get('data') or 'n/a'}",
    ]
    if search.get("label"):
        lines.insert(2, f"Label: {search['label']}")
    if search.get("date"):
        lines.insert(3 if search.get("label") else 2, f"Date: {search['date']}")
    if search.get("related_prior_search"):
        lines.append(f"Related search: {search['related_prior_search']}")
    link = agent_link(search)
    if link:
        lines.append(f"Agent: {link}")
    if search.get("branch"):
        lines.append(f"Branch: {search['branch']}")
    if search.get("footprint_type"):
        lines.append(
            f"Footprint: {search.get('footprint_type')} "
            f"({search.get('footprint_precision') or 'unspecified'})"
        )
    if obj_name:
        lines.append(f"Object: {obj_name}")
    if obj_note:
        lines.append(f"Note: {obj_note}")
    if extra_lines:
        lines.append("Unlocated / footprint notes:")
        lines.extend(f"- {line}" for line in extra_lines)
    return "\n".join(lines)


def taxonomy_hierarchy() -> dict[str, Any]:
    return {
        "class": "Skydex verdict",
        "subclasses": [{"class": name} for name in VERDICTS],
    }


def find_group(api: SkyPortal, name: str) -> dict[str, Any] | None:
    payload = api.request("GET", "groups", params={"name": name})
    data = payload.get("data")
    if isinstance(data, list):
        for group in data:
            if group.get("name") == name:
                return group
        return None
    if isinstance(data, dict):
        for key in ("user_groups", "all_groups", "user_accessible_groups"):
            for group in data.get(key) or []:
                if group.get("name") == name:
                    return group
    return None


def list_users(api: SkyPortal) -> list[dict[str, Any]]:
    payload = api.request("GET", "user")
    data = payload.get("data")
    if isinstance(data, dict):
        return list(data.get("users") or [])
    if isinstance(data, list):
        return data
    return []


def ensure_group(
    api: SkyPortal,
    name: str,
    description: str,
    user_id: int,
    member_ids: list[int],
    *,
    add_members: bool,
) -> int:
    existing = find_group(api, name)
    if existing is None:
        created = api.request(
            "POST",
            "groups",
            data={
                "name": name,
                "description": description,
                "group_admins": [user_id],
            },
        )
        group_id = int(created["data"]["id"])
    else:
        group_id = int(existing["id"])
        api.request(
            "PUT",
            f"groups/{group_id}",
            data={"name": name, "description": description},
        )
    if not add_members:
        return group_id
    detail = api.request("GET", f"groups/{group_id}").get("data") or {}
    have = {int(u["id"]) for u in detail.get("users") or [] if u.get("id") is not None}
    for member_id in member_ids:
        if member_id in have:
            continue
        try:
            api.request(
                "POST",
                f"groups/{group_id}/users",
                data={"userID": member_id, "admin": member_id == user_id},
            )
        except ApiError as exc:
            if "already" not in str(exc).lower():
                raise
    return group_id


def ensure_taxonomy(api: SkyPortal, group_ids: list[int]) -> int:
    payload = api.request("GET", "taxonomy")
    for tax in payload.get("data") or []:
        if tax.get("name") == TAXONOMY_NAME:
            tax_id = int(tax["id"])
            # Hierarchy edits are rejected, and this SkyPortal build errors on
            # group_ids updates. Keep the existing taxonomy and refresh metadata.
            api.request(
                "PUT",
                f"taxonomy/{tax_id}",
                data={"isLatest": True, "version": TAXONOMY_VERSION},
            )
            return tax_id
    created = api.request(
        "POST",
        "taxonomy",
        data={
            "name": TAXONOMY_NAME,
            "hierarchy": taxonomy_hierarchy(),
            "group_ids": group_ids,
            "provenance": "skydex",
            "version": TAXONOMY_VERSION,
            "isLatest": True,
        },
    )
    return int(created["data"]["taxonomy_id"])


def ensure_tag(api: SkyPortal, name: str) -> int:
    payload = api.request("GET", "objtagoption")
    for tag in payload.get("data") or []:
        if tag.get("name") == name:
            return int(tag["id"])
    created = api.request("POST", "objtagoption", data={"name": name})
    return int(created["data"]["id"])


def upsert_source(
    api: SkyPortal,
    *,
    obj_id: str,
    ra: float,
    dec: float,
    group_ids: list[int],
    origin: str,
) -> None:
    try:
        api.request("GET", f"sources/{quote(obj_id, safe='')}")
        exists = True
    except ApiError as exc:
        if "404" not in str(exc) and "Cannot find" not in str(exc):
            raise
        exists = False
    payload = {
        "id": obj_id,
        "ra": ra,
        "dec": dec,
        "group_ids": group_ids,
        "origin": origin,
    }
    if exists:
        api.request(
            "PATCH",
            f"sources/{quote(obj_id, safe='')}",
            data={"ra": ra, "dec": dec, "origin": origin},
        )
        api.request("POST", "sources", data=payload)
        return
    api.request("POST", "sources", data=payload)


def upsert_comment(api: SkyPortal, obj_id: str, text: str, group_ids: list[int], marker: str) -> str:
    payload = api.request("GET", f"sources/{quote(obj_id, safe='')}/comments")
    comments = payload.get("data") or []
    existing = next((c for c in comments if marker in str(c.get("text") or "")), None)
    if existing is None:
        api.request(
            "POST",
            f"sources/{quote(obj_id, safe='')}/comments",
            data={"text": text, "group_ids": group_ids},
        )
        return "created"
    if existing.get("text") != text:
        api.request(
            "PUT",
            f"sources/{quote(obj_id, safe='')}/comments/{existing['id']}",
            data={"text": text, "group_ids": group_ids},
        )
        return "updated"
    return "unchanged"


def upsert_classification(
    api: SkyPortal,
    *,
    obj_id: str,
    classification: str,
    taxonomy_id: int,
    group_ids: list[int],
) -> None:
    payload = api.request("GET", f"sources/{quote(obj_id, safe='')}")
    current = payload.get("data", {}).get("classifications") or []
    match = next(
        (
            c
            for c in current
            if c.get("origin") == CLASSIFICATION_ORIGIN
            and (
                c.get("taxonomy_id") == taxonomy_id
                or c.get("taxonomy_name") == TAXONOMY_NAME
            )
        ),
        None,
    )
    if match and match.get("id") is not None:
        api.request(
            "PUT",
            f"classification/{match['id']}",
            data={
                "classification": classification,
                "origin": CLASSIFICATION_ORIGIN,
                "taxonomy_id": taxonomy_id,
                "probability": 1.0,
                "group_ids": group_ids,
            },
        )
        return
    api.request(
        "POST",
        "classification",
        data={
            "obj_id": obj_id,
            "classification": classification,
            "origin": CLASSIFICATION_ORIGIN,
            "taxonomy_id": taxonomy_id,
            "probability": 1.0,
            "group_ids": group_ids,
        },
    )


def upsert_annotation(
    api: SkyPortal,
    *,
    obj_id: str,
    data: dict[str, Any],
    group_ids: list[int],
) -> None:
    payload = api.request("GET", f"sources/{quote(obj_id, safe='')}/annotations")
    annotations = payload.get("data") or []
    existing = next(
        (a for a in annotations if a.get("origin") == ANNOTATION_ORIGIN), None
    )
    body = {"origin": ANNOTATION_ORIGIN, "data": data, "group_ids": group_ids}
    if existing is None:
        api.request(
            "POST",
            f"sources/{quote(obj_id, safe='')}/annotations",
            data=body,
        )
        return
    api.request(
        "PUT",
        f"sources/{quote(obj_id, safe='')}/annotations/{existing['id']}",
        data={"data": data, "group_ids": group_ids},
    )


def reconcile_verdict_tags(
    api: SkyPortal,
    obj_id: str,
    tag_ids: dict[str, int],
    verdict: str,
    group_ids: list[int],
) -> None:
    wanted = tag_ids[verdict]
    payload = api.request("GET", "objtag", params={"obj_id": obj_id})
    owned = set(tag_ids.values())
    present = False
    for assoc in payload.get("data") or []:
        option_id = assoc.get("objtagoption_id")
        if option_id == wanted:
            present = True
            continue
        if option_id in owned and assoc.get("id") is not None:
            api.request("DELETE", f"objtag/{assoc['id']}")
    if not present:
        api.request(
            "POST",
            "objtag",
            data={
                "objtagoption_id": wanted,
                "obj_id": obj_id,
                "group_ids": group_ids,
            },
        )


def unique_obj_id(search_id: str, name: str, used: set[str]) -> str:
    prefix = search_prefix(search_id) if search_id.startswith("AST-") else search_id
    base = f"{prefix}-{slugify(name)}"
    candidate = base
    n = 2
    while candidate in used:
        candidate = f"{base}-{n}"
        n += 1
    used.add(candidate)
    return candidate


def parent_description(searches: list[dict[str, Any]], unlocated: dict[str, list[str]]) -> str:
    lines = [
        "Skydex research logbook. Sources are rebuilt from skydex/findings.json.",
        f"{len(searches)} searches (AST-1 through AST-33, plus later follow-up).",
        "",
        "Searches or objects without sky coordinates:",
    ]
    any_unlocated = False
    for search in searches:
        notes = unlocated.get(search["id"]) or []
        coord_items = collect_coord_items(search)
        if coord_items and not notes:
            continue
        if not notes and coord_items:
            continue
        any_unlocated = True
        lines.append(
            f"- {search['id']} [{search.get('verdict')}] {search.get('short_title')}: "
            f"{one_line_result(search)}"
        )
        for note in notes:
            lines.append(f"  {note}")
        link = agent_link(search)
        if link:
            lines.append(f"    Agent: {link}")
        if search.get("branch"):
            lines.append(f"    Branch: {search['branch']}")
    if not any_unlocated:
        lines.append("- none")
    return "\n".join(lines)


def hunt_description(hunt: str, searches: list[dict[str, Any]], unlocated: dict[str, list[str]]) -> str:
    lines = [f"Skydex hunt `{hunt}`."]
    for search in searches:
        if search.get("hunt") != hunt:
            continue
        lines.append(
            f"{search['id']} [{search.get('verdict')}] {search.get('short_title')}: "
            f"{one_line_result(search)}"
        )
        for note in unlocated.get(search["id"]) or []:
            lines.append(f"  {note}")
    return "\n".join(lines)


def list_group_sources(api: SkyPortal, group_id: int) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    page = 1
    while True:
        payload = api.request(
            "GET",
            "sources",
            params={"group_ids": group_id, "numPerPage": 500, "pageNumber": page},
        )
        data = payload.get("data") or {}
        batch = data.get("sources") or []
        sources.extend(batch)
        total = int(data.get("totalMatches") or 0)
        if not batch or len(sources) >= total:
            return sources
        page += 1


def importer_owned_stale_source(source: dict[str, Any], keep_ids: set[str]) -> bool:
    obj_id = str(source.get("id") or "")
    if not obj_id or obj_id in keep_ids:
        return False
    if not re.match(r"^(AST\d+|X)-", obj_id):
        return False
    if obj_id.startswith("X-") and not str(source.get("origin") or "").startswith(
        "skydex:"
    ):
        return False
    return True


def unsave_stale_sources(
    api: SkyPortal, group_ids: list[int], keep_ids: set[str]
) -> int:
    removed = 0
    seen: set[str] = set()
    for group_id in group_ids:
        for source in list_group_sources(api, group_id):
            obj_id = str(source.get("id") or "")
            if obj_id in seen or not importer_owned_stale_source(source, keep_ids):
                continue
            seen.add(obj_id)
            for gid in group_ids:
                try:
                    api.request(
                        "DELETE",
                        f"sources/{quote(obj_id, safe='')}",
                        data={"group_id": gid},
                    )
                except ApiError as exc:
                    if "No such source" not in str(exc):
                        raise
            removed += 1
    return removed


def import_findings(
    api: SkyPortal,
    findings: list[dict[str, Any]],
    *,
    workers: int = 8,
    add_members: bool = False,
) -> dict[str, int]:
    profile = api.request("GET", "internal/profile")["data"]
    user_id = int(profile["id"])
    member_ids = sorted(
        {user_id, *[int(u["id"]) for u in list_users(api) if u.get("id") is not None]}
    )

    unlocated = {s["id"]: collect_unlocated(s) for s in findings}
    parent_id = ensure_group(
        api,
        PARENT_GROUP,
        parent_description(findings, unlocated),
        user_id,
        member_ids,
        add_members=add_members,
    )
    hunts = sorted({str(s.get("hunt")) for s in findings if s.get("hunt")})
    hunt_ids = {
        hunt: ensure_group(
            api,
            hunt_group_name(hunt),
            hunt_description(hunt, findings, unlocated),
            user_id,
            member_ids,
            add_members=add_members,
        )
        for hunt in hunts
    }
    taxonomy_id = ensure_taxonomy(api, [parent_id, *hunt_ids.values()])
    tag_ids = {verdict: ensure_tag(api, TAG_FOR_VERDICT[verdict]) for verdict in VERDICTS}

    used_ids: set[str] = set()
    jobs: list[dict[str, Any]] = []
    for search in findings:
        hunt = search.get("hunt")
        group_ids = [parent_id]
        if hunt:
            group_ids.append(hunt_ids[str(hunt)])
        extra = unlocated.get(search["id"]) or []
        items = collect_coord_items(search)
        for item in items:
            obj_id = unique_obj_id(search["id"], str(item.get("name") or "unnamed"), used_ids)
            jobs.append(
                {
                    "search": search,
                    "item": item,
                    "obj_id": obj_id,
                    "group_ids": group_ids,
                    "extra": extra if item is items[0] else [],
                }
            )

    stats = {
        "sources": 0,
        "comments_created": 0,
        "comments_updated": 0,
        "comments_unchanged": 0,
        "unlocated_searches": sum(
            1 for s in findings if not collect_coord_items(s)
        ),
        "sources_removed": 0,
    }

    def load_one(job: dict[str, Any]) -> str:
        search = job["search"]
        item = job["item"]
        obj_id = job["obj_id"]
        group_ids = job["group_ids"]
        verdict = object_verdict(search, item)
        upsert_source(
            api,
            obj_id=obj_id,
            ra=float(item["ra_deg"]),
            dec=float(item["dec_deg"]),
            group_ids=group_ids,
            origin=f"skydex:{search['id']}",
        )
        marker = COMMENT_MARKER.format(search_id=search["id"])
        comment_status = upsert_comment(
            api,
            obj_id,
            comment_text(
                search,
                obj_name=str(item.get("name") or obj_id),
                obj_note=item.get("note"),
                extra_lines=job["extra"] or None,
            ),
            group_ids,
            marker,
        )
        upsert_classification(
            api,
            obj_id=obj_id,
            classification=verdict,
            taxonomy_id=taxonomy_id,
            group_ids=group_ids,
        )
        upsert_annotation(
            api,
            obj_id=obj_id,
            data={
                "search_id": search["id"],
                "hunt": search.get("hunt"),
                "verdict": verdict,
                "search_verdict": search.get("verdict"),
                "object_name": item.get("name"),
                "coord_source": item.get("coord_source"),
                "agent": agent_link(search),
                "branch": search.get("branch"),
            },
            group_ids=group_ids,
        )
        reconcile_verdict_tags(api, obj_id, tag_ids, verdict, group_ids)
        return comment_status

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(load_one, job) for job in jobs]
        for fut in as_completed(futures):
            status = fut.result()
            stats["sources"] += 1
            stats[f"comments_{status}"] += 1

    stats["sources_removed"] = unsave_stale_sources(
        api,
        [parent_id, *hunt_ids.values()],
        {job["obj_id"] for job in jobs},
    )
    return stats


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("SKYPORTAL_URL", "http://127.0.0.1:5000"),
        help="SkyPortal/Fritz base URL (default: http://127.0.0.1:5000)",
    )
    parser.add_argument("--token", default=None, help="API token (never printed)")
    parser.add_argument("--token-file", default=None, help="File containing the API token")
    parser.add_argument(
        "--findings",
        default=str(DEFAULT_FINDINGS),
        help="Path to findings.json",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow a non-localhost base URL (required for fritz.science)",
    )
    parser.add_argument("--workers", type=int, default=8)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    assert_safe_base_url(args.base_url, args.allow_remote)
    local = is_local_url(args.base_url)
    token = load_token(args.token, args.token_file, allow_local_fallback=local)
    findings = json.loads(Path(args.findings).read_text())
    if not isinstance(findings, list):
        raise SystemExit("findings.json must be a list of searches")
    findings = normalize_findings(findings)
    lock_path = Path("/tmp/skydex-import.lock")
    with lock_path.open("w") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        api = SkyPortal(args.base_url, token)
        stats = import_findings(
            api, findings, workers=args.workers, add_members=local
        )
        group = find_group(api, PARENT_GROUP)
        if group is None:
            raise SystemExit("Skydex group was not created")
        sources = api.request(
            "GET",
            "sources",
            params={"numPerPage": 1, "group_ids": group["id"]},
        )
        total = (sources.get("data") or {}).get("totalMatches")
    print(
        "Skydex import complete: "
        f"{stats['sources']} sources processed, "
        f"comments created={stats['comments_created']} "
        f"updated={stats['comments_updated']} "
        f"unchanged={stats['comments_unchanged']}, "
        f"removed={stats['sources_removed']}, "
        f"unlocated searches={stats['unlocated_searches']}, "
        f"Skydex group source count={total}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
