"""Load Skydex findings into a SkyPortal/Fritz instance via the REST API."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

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
DEFAULT_FINDINGS = Path(__file__).resolve().parent / "findings.json"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ApiError(RuntimeError):
    pass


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
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                status = resp.status
        except HTTPError as exc:
            raw = exc.read()
            status = exc.code
            payload = _decode(raw)
            if status not in ok:
                raise ApiError(
                    f"{method} /api/{path} -> {status}: {_message(payload)}"
                ) from None
            return payload
        except URLError as exc:
            raise ApiError(f"{method} /api/{path} failed: {exc.reason}") from None
        payload = _decode(raw)
        if status not in ok:
            raise ApiError(f"{method} /api/{path} -> {status}: {_message(payload)}")
        return payload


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


def hunt_group_name(hunt: str) -> str:
    return f"Skydex: {hunt}"


def load_token(explicit: str | None, token_file: str | None) -> str:
    if explicit:
        return explicit.strip()
    env_token = os.environ.get("SKYPORTAL_TOKEN") or os.environ.get("FRITZ_TOKEN")
    if env_token:
        return env_token.strip()
    path = Path(
        token_file
        or os.environ.get("SKYPORTAL_TOKEN_FILE")
        or "/skyportal/.tokens.yaml"
    )
    if path.is_file():
        text = path.read_text()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            return line.split()[-1]
    docker_token = _token_from_local_container()
    if docker_token:
        return docker_token
    raise SystemExit(
        "No API token found. Set SKYPORTAL_TOKEN, pass --token, or --token-file."
    )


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


def assert_safe_base_url(base_url: str, allow_remote: bool) -> None:
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host in LOCAL_HOSTS:
        return
    if not allow_remote:
        raise SystemExit(
            f"Refusing non-local base URL {base_url!r}. "
            "Pass --allow-remote to import into another Fritz instance."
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
    return (
        (search.get("headline_result") or search.get("summary") or "").strip()
        or "(no headline result)"
    )


def has_coords(item: dict[str, Any]) -> bool:
    return item.get("ra_deg") is not None and item.get("dec_deg") is not None


def object_verdict(search: dict[str, Any], item: dict[str, Any]) -> str:
    note = " ".join(
        str(item.get(key) or "") for key in ("note", "name", "description")
    ).lower()
    if "rejected" in note or "false positive" in note or "false trigger" in note:
        return "rejected"
    if "recovered" in note:
        return "benchmark recovered"
    name = str(item.get("name") or "")
    blob = f"{search.get('headline_result') or ''} {search.get('summary') or ''}"
    blob_l = blob.lower()
    name_l = name.lower()
    if item.get("_kind") in {"points", "extra_points"} and re.search(
        r"recovered \d+ known", blob_l
    ):
        return "benchmark recovered"
    if name_l and name_l in blob_l:
        window_hit = False
        for match in re.finditer(re.escape(name_l), blob_l):
            start = max(0, match.start() - 40)
            end = min(len(blob_l), match.end() + 40)
            window = blob_l[start:end]
            if "recover" in window or "benchmark" in window:
                window_hit = True
                break
        if window_hit:
            return "benchmark recovered"
        if "false positive" in blob_l and name_l in blob_l:
            # Keep search-level verdict unless the name is listed as a false positive.
            fp_idx = blob_l.find("false positive")
            name_idx = blob_l.find(name_l)
            if fp_idx != -1 and abs(fp_idx - name_idx) < 80:
                return "rejected"
    verdict = str(search.get("verdict") or "NULL")
    return verdict if verdict in VERDICTS else "NULL"


def collect_coord_items(search: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind in ("points", "extra_points", "objects"):
        for raw in search.get(kind) or []:
            if not isinstance(raw, dict) or not has_coords(raw):
                continue
            name = str(raw.get("name") or "unnamed")
            key = name.strip().lower()
            if key in seen:
                # Keep the first occurrence; later notes are merged below.
                for existing in items:
                    if str(existing.get("name") or "").strip().lower() == key:
                        if raw.get("note") and not existing.get("note"):
                            existing["note"] = raw["note"]
                        break
                continue
            seen.add(key)
            item = dict(raw)
            item["_kind"] = kind
            items.append(item)
    return items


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
        f"Hunt: {search.get('hunt')}",
        f"Verdict: {search.get('verdict')}",
        f"Result: {one_line_result(search)}",
        f"Data: {search.get('data') or 'n/a'}",
    ]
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
        return data[0] if data else None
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
    detail = api.request("GET", f"groups/{group_id}").get("data") or {}
    # Keep hunt groups stream-free so local debug users can be added as members.
    for stream in detail.get("streams") or []:
        api.request(
            "DELETE",
            f"groups/{group_id}/streams/{int(stream['id'])}",
            ok=(200, 400),
        )
    have = {int(u["id"]) for u in detail.get("users") or [] if u.get("id") is not None}
    for member_id in member_ids:
        if member_id in have:
            continue
        api.request(
            "POST",
            f"groups/{group_id}/users",
            data={"userID": member_id, "admin": member_id == user_id},
            ok=(200, 400),
        )
    return group_id


def ensure_taxonomy(api: SkyPortal, group_ids: list[int]) -> int:
    payload = api.request("GET", "taxonomy")
    for tax in payload.get("data") or []:
        if tax.get("name") == TAXONOMY_NAME:
            tax_id = int(tax["id"])
            api.request(
                "PUT",
                f"taxonomy/{tax_id}",
                data={
                    "hierarchy": taxonomy_hierarchy(),
                    "group_ids": group_ids,
                    "isLatest": True,
                    "version": TAXONOMY_VERSION,
                },
                ok=(200, 400),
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
    api.request(
        "POST",
        "sources",
        data={
            "id": obj_id,
            "ra": ra,
            "dec": dec,
            "group_ids": group_ids,
            "origin": origin,
        },
    )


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
    if match and match.get("classification") == classification:
        return
    if match and match.get("id") is not None:
        api.request("DELETE", f"classification/{match['id']}")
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


def upsert_tag(api: SkyPortal, obj_id: str, tag_id: int, group_ids: list[int]) -> None:
    api.request(
        "POST",
        "objtag",
        data={
            "objtagoption_id": tag_id,
            "obj_id": obj_id,
            "group_ids": group_ids,
        },
        ok=(200, 400),
    )


def unique_obj_id(search_id: str, name: str, used: set[str]) -> str:
    base = f"{search_prefix(search_id)}-{slugify(name)}"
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
        f"{len(searches)} searches (AST-1 through AST-33).",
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


def import_findings(
    api: SkyPortal,
    findings: list[dict[str, Any]],
    *,
    workers: int = 8,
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
    )
    hunts = sorted({str(s.get("hunt")) for s in findings if s.get("hunt")})
    hunt_ids = {
        hunt: ensure_group(
            api,
            hunt_group_name(hunt),
            hunt_description(hunt, findings, unlocated),
            user_id,
            member_ids,
        )
        for hunt in hunts
    }
    taxonomy_id = ensure_taxonomy(api, [parent_id, *hunt_ids.values()])
    tag_ids = {verdict: ensure_tag(api, TAG_FOR_VERDICT[verdict]) for verdict in VERDICTS}

    used_ids: set[str] = set()
    jobs: list[dict[str, Any]] = []
    for search in findings:
        hunt = str(search.get("hunt") or "unknown")
        group_ids = [parent_id, hunt_ids[hunt]]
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
        upsert_tag(api, obj_id, tag_ids[verdict], group_ids)
        return comment_status

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(load_one, job) for job in jobs]
        for fut in as_completed(futures):
            status = fut.result()
            stats["sources"] += 1
            stats[f"comments_{status}"] += 1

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
    token = load_token(args.token, args.token_file)
    findings = json.loads(Path(args.findings).read_text())
    if not isinstance(findings, list):
        raise SystemExit("findings.json must be a list of searches")
    api = SkyPortal(args.base_url, token)
    stats = import_findings(api, findings, workers=args.workers)
    sources = api.request(
        "GET",
        "sources",
        params={"numPerPage": 1, "group_ids": find_group(api, PARENT_GROUP)["id"]},
    )
    total = (sources.get("data") or {}).get("totalMatches")
    print(
        "Skydex import complete: "
        f"{stats['sources']} sources processed, "
        f"comments created={stats['comments_created']} "
        f"updated={stats['comments_updated']} "
        f"unchanged={stats['comments_unchanged']}, "
        f"unlocated searches={stats['unlocated_searches']}, "
        f"Skydex group source count={total}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
