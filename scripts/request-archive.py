#!/usr/bin/env python3
"""Sanitize public request captures and render inert request-library artifacts."""

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import zipfile


UTC = dt.timezone.utc
CAPTURE_PARTS = ("var", "lib", "attackbox-public-capture", "requests")
CAPTURE_NAME = re.compile(r"^capture-(\d{8})[.]jsonl$")
DATE_NAME = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_VALUE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:[.](\d{1,9}))?(Z|[+]00:00)$")
MAX_DIRECTORY_ENTRIES = 4096
MAX_CAPTURE_BYTES = 256 << 20
MAX_RECORD_BYTES = 512 << 10
MAX_INDEX_BYTES = 1 << 20
MAX_CASE_BYTES = 16 << 20

METHODS = frozenset(("GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"))
PORTS = frozenset((80, 443, 1234, 3000, 4000, 8000, 8080, 8188, 8888, 11434))
BODY_STATES = frozenset(("json-object", "json-array", "text", "not-json", "not-retained", "none", "withheld"))
JSON_TYPES = frozenset(("object", "array", "string", "number", "boolean", "null"))
APPROVED_FIELDS = frozenset((
    "format", "input", "max_output_tokens", "max_tokens", "messages", "model", "options",
    "prompt", "response_format", "stream", "stream_options", "system", "text", "thinking",
    "tool_choice", "tools",
))
BENIGN_PROMPTS = frozenset((
    "hi", "Hi", "hello", "Hello", "hello world", "ping", "Ping", "test", "test prompt",
    "Say hello in one word.", "What is 2+2?", "What is 2 + 2?",
))
PROBES = frozenset((
    "proxy", "root", "env_file", "vcs", "wordpress", "actuator", "cgi",
    "admin", "php", "discovery", "config_file", "llm_api", "other",
))

ROUTE = re.compile(
    r"^(?:/unmatched|/|/health|/version|/api/version|/api/ps|/api/v0/models|/[.]env|"
    r"/api/config|/static/favicon[.]png|/api/v1/auths/sign(?:up|in)|"
    r"/api/v1/(?:tools|functions)(?:/(?:create|id/\{id\}/(?:delete|toggle)))?|"
    r"/openai/(?:config|responses)|/health/(?:liveliness|liveness|readiness)|"
    r"(?:/v1)?/(?:model|key)/info|/key/(?:list|generate)|/config/update|"
    r"/guardrails/test_custom_code|(?:/api)?/(?:system_stats|queue|history|prompt|userdata/[{]file[}])|"
    r"/login|/lab|/tree|/api|/api/(?:status|kernels|contents|sessions|terminals|kernelspecs)|"
    r"(?:/(?:v1|v2|v3|api|openai|azure|llm|ai|proxy|gateway|inference|litellm|ollama|anthropic|"
    r"deployments/[{]deployment[}]|engines/[{]model[}])){0,4}/"
    r"(?:models|chat/completions|completions|embeddings|messages|responses|api/tags|api/chat|api/generate|"
    r"api/show|api/pull|api/create|api/delete|api/embed|api/embeddings|mcp))$"
)

AGENT_PREFIXES = (
    (re.compile(r"^aiohttp(?:/|$| )", re.I), "aiohttp"),
    (re.compile(r"^apache-httpclient(?:/|$| )", re.I), "Apache-HttpClient"),
    (re.compile(r"^curl(?:/|$| )", re.I), "curl"),
    (re.compile(r"^go-http-client(?:/|$| )", re.I), "Go-http-client"),
    (re.compile(r"^httpie(?:/|$| )", re.I), "HTTPie"),
    (re.compile(r"^java(?:/|$| )", re.I), "Java"),
    (re.compile(r"^mozilla(?:/|$| )", re.I), "Mozilla"),
    (re.compile(r"^node-fetch(?:/|$| )", re.I), "node-fetch"),
    (re.compile(r"^okhttp(?:/|$| )", re.I), "okhttp"),
    (re.compile(r"^postmanruntime(?:/|$| )", re.I), "PostmanRuntime"),
    (re.compile(r"^python-httpx(?:/|$| )", re.I), "python-httpx"),
    (re.compile(r"^python-requests(?:/|$| )", re.I), "python-requests"),
    (re.compile(r"^undici(?:/|$| )", re.I), "undici"),
    (re.compile(r"^wget(?:/|$| )", re.I), "Wget"),
)
AGENTS = frozenset(label for _, label in AGENT_PREFIXES) | {"Other", "Not recorded"}

CASES = (
    ("2026-11-27", "ollama-prompt-journey", "6cd9fbf539daa2fbd2ef257bfe1d715a469259f52fffaf5aec3472bb9b2e32ae"),
    ("2026-11-28", "chat-body-limit", "5c1a4493f3daa86c29a1e280aa492e065fa192f6c9cf099ed9eef18286778bbe"),
)

RECORD_KEYS = frozenset((
    "id", "time", "origin", "method", "route", "port", "status", "agent", "query",
    "capturedBytes", "bodyState", "bodyTruncated", "fields", "prompt", "probe",
))
CASE_KEYS = frozenset(("time", "request", "query", "headers", "status", "retainedBytes", "finalUser", "body"))


class ArchiveError(Exception):
    pass


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_constant(_value):
    raise ValueError("non-finite JSON number")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _decode_json(data):
    return json.loads(data, object_pairs_hook=_object, parse_constant=_reject_constant)


def _regular_bytes(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ArchiveError("unreadable file") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ArchiveError("invalid file")
        chunks = []
        remaining = info.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1 << 20))
            if not chunk:
                raise ArchiveError("short file")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _load_json(path, limit):
    try:
        return _decode_json(_regular_bytes(path, limit))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ArchiveError("invalid JSON") from exc


def _date(value):
    if not isinstance(value, str) or not DATE_NAME.fullmatch(value):
        raise ArchiveError("invalid date")
    try:
        parsed = dt.date.fromisoformat(value)
    except ValueError as exc:
        raise ArchiveError("invalid date") from exc
    if parsed.isoformat() != value:
        raise ArchiveError("invalid date")
    return parsed


def _time(value):
    if not isinstance(value, str):
        raise ArchiveError("invalid time")
    match = TIME_VALUE.fullmatch(value)
    if not match:
        raise ArchiveError("invalid time")
    try:
        base = dt.datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ArchiveError("invalid time") from exc
    fraction = match.group(2) or ""
    canonical = match.group(1) + (("." + fraction) if fraction else "") + "Z"
    return base.date(), (base, (fraction + "000000000")[:9]), canonical


def _normal_ip(value):
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _own_addresses(value):
    result = set()
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            result.add(_normal_ip(item))
        except ValueError as exc:
            raise ArchiveError("invalid own address") from exc
    return result


def _origin(row, own):
    user_agent = row.get("user_agent")
    if isinstance(user_agent, str) and user_agent.startswith("attackbox-deploy-test/"):
        return "test"
    peer = row.get("peer")
    if not isinstance(peer, str):
        return "unknown"
    try:
        address = _normal_ip(peer)
    except ValueError:
        return "unknown"
    if address in own or address.is_loopback:
        return "test"
    if (not address.is_global or address.is_multicast or address.is_unspecified or
            address.is_link_local or address.is_reserved):
        return "unknown"
    return "outside"


def _stub(record_id, origin="unknown"):
    return {
        "id": record_id,
        "time": None,
        "origin": origin,
        "method": "Other",
        "route": "Other",
        "port": 0,
        "status": 0,
        "agent": "Not recorded",
        "probe": None,
        "query": False,
        "capturedBytes": 0,
        "bodyState": "withheld",
        "bodyTruncated": False,
        "fields": [],
        "prompt": None,
    }


def _agent(value):
    if not isinstance(value, str) or not value:
        return "Not recorded"
    for pattern, label in AGENT_PREFIXES:
        if pattern.match(value):
            return label
    return "Other"


def _json_type(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if _is_int(value) or isinstance(value, float) and math.isfinite(value):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return None


def _content(value):
    if isinstance(value, str) and value.strip():
        return value
    if not isinstance(value, list):
        return None
    parts = []
    for part in value:
        if not isinstance(part, dict) or part.get("type") not in ("text", "input_text"):
            continue
        text = part.get("text")
        if isinstance(text, str) and text.strip():
            parts.append(text)
    return tuple(parts) if parts else None


def _last_user(messages):
    if not isinstance(messages, list):
        return None
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            text = _content(message.get("content"))
            if text is not None:
                return text
    return None


def _prompt(body, route):
    if not isinstance(body, dict):
        return None
    text = body.get("prompt")
    if not isinstance(text, str) or not text.strip():
        messages = body.get("messages")
        responses = route.rstrip("/").endswith("/responses")
        if responses and (not isinstance(messages, list) or not messages):
            messages = body.get("input")
        text = _last_user(messages)
        if text is None and responses and isinstance(body.get("input"), str) and body["input"].strip():
            text = body["input"]
    if text is None:
        return None
    if isinstance(text, tuple):
        exact = text[0] if len(text) == 1 else None
        return {"characters": sum(map(len, text)) + len(text) - 1, "text": exact if exact in BENIGN_PROMPTS else None}
    return {"characters": len(text), "text": text if text in BENIGN_PROMPTS else None}


def _body(body, not_retained, route):
    if not body:
        return ("not-retained" if not_retained else "none"), [], None
    try:
        parsed = _decode_json(body)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        state = "not-json" if body.lstrip().startswith(("{", "[")) else "text"
        return state, [], None
    if isinstance(parsed, dict):
        fields = []
        for name in sorted(parsed):
            kind = _json_type(parsed[name])
            if name in APPROVED_FIELDS and kind is not None:
                fields.append([name, kind])
        return "json-object", fields, _prompt(parsed, route)
    if isinstance(parsed, list):
        return "json-array", [], None
    return ("text" if isinstance(parsed, str) else "not-json"), [], None


def _sanitize(row, record_id, day, own):
    if not isinstance(row, dict):
        return _stub(record_id)
    origin = _origin(row, own)
    if origin != "outside":
        return _stub(record_id, origin)
    try:
        observed_day, _, timestamp = _time(row.get("time"))
    except ArchiveError:
        return _stub(record_id)
    if observed_day != day:
        return _stub(record_id)

    raw_method = row.get("method")
    method = raw_method if isinstance(raw_method, str) and raw_method in METHODS else "Other"
    raw_route = row.get("route")
    route = raw_route if isinstance(raw_route, str) and ROUTE.fullmatch(raw_route) else "Other"
    raw_port = row.get("port")
    port = raw_port if _is_int(raw_port) and raw_port in PORTS else 0
    raw_status = row.get("status")
    status = raw_status if _is_int(raw_status) and 100 <= raw_status <= 599 else 0
    target = row.get("target")
    query = isinstance(target, str) and "?" in target

    raw_body = row.get("body")
    body = raw_body if isinstance(raw_body, str) else ""
    captured = len(body.encode("utf-8", errors="replace"))
    raw_bytes = row.get("body_bytes")
    truncated = row.get("body_truncated") is True
    state, fields, prompt = _body(
        body, status == 413 or truncated or (_is_int(raw_bytes) and raw_bytes > 0),
        target.split("?", 1)[0] if isinstance(target, str) else route,
    )
    if truncated and prompt is not None:
        prompt["text"] = None
    raw_probe = row.get("probe")
    probe = raw_probe if isinstance(raw_probe, str) and raw_probe in PROBES else None

    return {
        "id": record_id,
        "time": timestamp,
        "origin": origin,
        "method": method,
        "route": route,
        "port": port,
        "status": status,
        "agent": _agent(row.get("user_agent")),
        "probe": probe,
        "query": query,
        "capturedBytes": captured,
        "bodyState": state,
        "bodyTruncated": truncated,
        "fields": fields,
        "prompt": prompt,
    }


def _capture_lines(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ArchiveError("unreadable capture") from exc
    stream = os.fdopen(descriptor, "rb")
    try:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CAPTURE_BYTES:
            raise ArchiveError("invalid capture")
        line_number = 0
        remaining = info.st_size
        while remaining:
            first = stream.readline(min(remaining, MAX_RECORD_BYTES + 2))
            if not first:
                raise ArchiveError("short capture")
            remaining -= len(first)
            line_number += 1
            complete = first.endswith(b"\n")
            oversized = len(first) > MAX_RECORD_BYTES + 1
            while not complete and remaining:
                part = stream.readline(min(remaining, MAX_RECORD_BYTES + 2))
                if not part:
                    raise ArchiveError("short capture")
                remaining -= len(part)
                complete = part.endswith(b"\n")
                oversized = True
            if not complete:
                yield line_number, None, "unfinished"
                return
            payload = first[:-1].removesuffix(b"\r")
            if oversized:
                yield line_number, None, "oversized"
            else:
                yield line_number, payload, "record"
    finally:
        stream.close()


def _bounded_entries(entries):
    result = []
    for entry in entries:
        if len(result) == MAX_DIRECTORY_ENTRIES:
            raise ArchiveError("directory too large")
        result.append(entry)
    return result


def _capture_files(root):
    try:
        resolved_root = root.resolve(strict=True)
    except OSError as exc:
        raise ArchiveError("invalid archive root") from exc
    if not resolved_root.is_dir():
        raise ArchiveError("invalid archive root")
    directory = resolved_root.joinpath(*CAPTURE_PARTS)
    current = resolved_root
    try:
        for part in CAPTURE_PARTS:
            current = current / part
            if current.is_symlink() or not current.is_dir():
                raise ArchiveError("invalid capture directory")
        with os.scandir(directory) as scan:
            entries = _bounded_entries(scan)
    except OSError as exc:
        raise ArchiveError("invalid capture directory") from exc
    files = []
    for entry in entries:
        match = CAPTURE_NAME.fullmatch(entry.name)
        if not match:
            continue
        if not entry.is_file(follow_symlinks=False):
            raise ArchiveError("invalid capture file")
        try:
            day = dt.datetime.strptime(match.group(1), "%Y%m%d").date()
        except ValueError as exc:
            raise ArchiveError("invalid capture date") from exc
        files.append((day, Path(entry.path)))
    return sorted(files)


def _compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _dump(path, value):
    path.write_text(_compact(value) + "\n", encoding="utf-8")


def _dump_snapshot(path, date, records):
    with path.open("w", encoding="utf-8") as stream:
        stream.write('{"date":' + _compact(date) + ',"records":[\n')
        for i, record in enumerate(records):
            if i:
                stream.write(",\n")
            stream.write(_compact(record))
        stream.write("\n]}\n")


def _check_collection_directory(path):
    if path.is_symlink() or not path.is_dir():
        raise ArchiveError("invalid output directory")
    entries = _bounded_entries(path.iterdir())
    for entry in entries:
        if entry.is_symlink() or not entry.is_file():
            raise ArchiveError("unexpected output entry")
        if entry.name != "index.json" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}[.]json", entry.name):
            raise ArchiveError("unexpected output entry")


def _publish_collection(stage, output):
    output.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(output):
        os.replace(stage, output)
        return
    _check_collection_directory(output)
    backup_parent = Path(tempfile.mkdtemp(prefix=f".{output.name}.backup-", dir=output.parent))
    backup = backup_parent / "previous"
    try:
        os.replace(output, backup)
        try:
            os.replace(stage, output)
        except BaseException:
            os.replace(backup, output)
            raise
        shutil.rmtree(backup)
    finally:
        shutil.rmtree(backup_parent, ignore_errors=True)


def collect(archive_root, output, own_value):
    own = _own_addresses(own_value)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    prior = {}
    if os.path.lexists(output):
        prior = {day: records for day, _, records in _validated_data(output)}
    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.collect-", dir=output.parent))
    totals = {"days": 0, "records": 0, "outside": 0, "test": 0, "unknown": 0, "prompts": 0, "unfinished": 0}
    days = []

    def index_day(date_value, records):
        _dump_snapshot(stage / f"{date_value}.json", date_value, records)
        outside = sum(record["origin"] == "outside" for record in records)
        prompts = sum(record["prompt"] is not None for record in records)
        through = next((record["time"] for record in reversed(records) if record["time"]), None)
        days.append({"date": date_value, "count": len(records), "outside": outside, "prompts": prompts, "through": through})
        for record in records:
            totals[record["origin"]] += 1
        totals["records"] += len(records)
        totals["prompts"] += prompts

    try:
        for day, path in _capture_files(Path(archive_root)):
            records = []
            for line_number, payload, kind in _capture_lines(path):
                if kind == "unfinished":
                    totals["unfinished"] += 1
                    continue
                if payload is None:
                    record = _stub(line_number)
                else:
                    try:
                        raw = _decode_json(payload)
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                        raw = None
                    record = _sanitize(raw, line_number, day, own)
                records.append(record)
            records.sort(key=lambda record: (record["time"] is None, _time(record["time"])[1] if record["time"] else (), record["id"]))
            date_value = day.isoformat()
            if date_value in prior:
                before = {record["id"]: record for record in prior.pop(date_value)}
                for record in records:
                    previous = before.pop(record["id"], None)
                    if previous and previous["origin"] == "outside" and record["origin"] == "test":
                        continue
                    if previous is not None and previous != record:
                        raise ArchiveError("published record changed")
                if before:
                    raise ArchiveError("published records missing")
            index_day(date_value, records)
        for date_value, records in prior.items():
            index_day(date_value, records)
        days.sort(key=lambda value: value["date"])
        totals["days"] = len(days)
        _dump(stage / "index.json", {"days": days})
        _publish_collection(stage, output)
        stage = None
        return totals
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


def _validate_stub(record):
    expected = _stub(record["id"], record["origin"])
    if record != expected:
        raise ArchiveError("invalid withheld record")


def _validate_record(record, day):
    if not isinstance(record, dict) or frozenset(record) != RECORD_KEYS:
        raise ArchiveError("invalid record")
    if not _is_int(record["id"]) or record["id"] <= 0:
        raise ArchiveError("invalid record")
    if record["origin"] not in ("outside", "test", "unknown"):
        raise ArchiveError("invalid record")
    if record["origin"] != "outside":
        _validate_stub(record)
        return
    observed_day, _, canonical = _time(record["time"])
    if observed_day != day or canonical != record["time"]:
        raise ArchiveError("invalid record")
    if not isinstance(record["method"], str) or record["method"] not in METHODS | {"Other"}:
        raise ArchiveError("invalid record")
    if record["route"] != "Other" and (not isinstance(record["route"], str) or not ROUTE.fullmatch(record["route"])):
        raise ArchiveError("invalid record")
    if not _is_int(record["port"]) or record["port"] not in PORTS | {0}:
        raise ArchiveError("invalid record")
    if not _is_int(record["status"]) or record["status"] != 0 and not 100 <= record["status"] <= 599:
        raise ArchiveError("invalid record")
    if (not isinstance(record["agent"], str) or record["agent"] not in AGENTS or
            not isinstance(record["query"], bool)):
        raise ArchiveError("invalid record")
    if record["probe"] is not None and (not isinstance(record["probe"], str) or record["probe"] not in PROBES):
        raise ArchiveError("invalid record")
    if not _is_int(record["capturedBytes"]) or not 0 <= record["capturedBytes"] <= MAX_RECORD_BYTES:
        raise ArchiveError("invalid record")
    if (not isinstance(record["bodyState"], str) or record["bodyState"] not in BODY_STATES - {"withheld"} or
            not isinstance(record["bodyTruncated"], bool)):
        raise ArchiveError("invalid record")
    fields = record["fields"]
    if not isinstance(fields, list):
        raise ArchiveError("invalid record")
    previous = None
    for field in fields:
        if (not isinstance(field, list) or len(field) != 2 or
                not isinstance(field[0], str) or not isinstance(field[1], str) or
                field[0] not in APPROVED_FIELDS or field[1] not in JSON_TYPES or
                previous is not None and field[0] <= previous):
            raise ArchiveError("invalid record")
        previous = field[0]
    prompt = record["prompt"]
    if prompt is not None:
        if not isinstance(prompt, dict) or frozenset(prompt) != {"characters", "text"}:
            raise ArchiveError("invalid prompt")
        characters, text = prompt["characters"], prompt["text"]
        if not _is_int(characters) or not 0 <= characters <= MAX_RECORD_BYTES:
            raise ArchiveError("invalid prompt")
        if text is not None and (not isinstance(text, str) or text not in BENIGN_PROMPTS or len(text) != characters):
            raise ArchiveError("invalid prompt")


def _validated_data(data):
    data = Path(data)
    index = _load_json(data / "index.json", MAX_INDEX_BYTES)
    if not isinstance(index, dict) or frozenset(index) != {"days"} or not isinstance(index["days"], list):
        raise ArchiveError("invalid index")
    summaries = index["days"]
    dates = []
    snapshots = []
    for summary in summaries:
        if not isinstance(summary, dict) or frozenset(summary) != {"date", "count", "outside", "prompts", "through"}:
            raise ArchiveError("invalid index")
        day = _date(summary["date"])
        if dates and summary["date"] <= dates[-1]:
            raise ArchiveError("invalid index order")
        dates.append(summary["date"])
        for name in ("count", "outside", "prompts"):
            if not _is_int(summary[name]) or summary[name] < 0:
                raise ArchiveError("invalid index")
        through = summary["through"]
        if through is not None:
            through_day, _, canonical = _time(through)
            if through_day != day or canonical != through:
                raise ArchiveError("invalid index")

        snapshot_path = data / f"{summary['date']}.json"
        snapshot = _load_json(snapshot_path, MAX_CAPTURE_BYTES)
        if (not isinstance(snapshot, dict) or frozenset(snapshot) != {"date", "records"} or
                snapshot["date"] != summary["date"] or not isinstance(snapshot["records"], list)):
            raise ArchiveError("invalid snapshot")
        seen = set()
        previous = None
        for record in snapshot["records"]:
            _validate_record(record, day)
            if record["id"] in seen:
                raise ArchiveError("duplicate record")
            seen.add(record["id"])
            key = (record["time"] is None, _time(record["time"])[1] if record["time"] else (), record["id"])
            if previous is not None and key < previous:
                raise ArchiveError("invalid record order")
            previous = key
        if seen != set(range(1, len(seen) + 1)):
            raise ArchiveError("missing physical record")
        records = snapshot["records"]
        outside = [record for record in records if record["origin"] == "outside"]
        prompts = sum(record["prompt"] is not None for record in records)
        latest = max((record["time"] for record in outside), key=lambda value: _time(value)[1], default=None)
        if (summary["count"] != len(records) or summary["outside"] != len(outside) or
                summary["prompts"] != prompts or summary["through"] != latest):
            raise ArchiveError("index mismatch")
        snapshots.append((summary["date"], snapshot_path, records))

    try:
        entries = _bounded_entries(data.iterdir())
    except OSError as exc:
        raise ArchiveError("invalid data directory") from exc
    expected = {"index.json", *(f"{value}.json" for value in dates)}
    if {entry.name for entry in entries} != expected:
        raise ArchiveError("unexpected data file")
    if any(entry.is_symlink() or not entry.is_file() for entry in entries):
        raise ArchiveError("invalid data file")
    return snapshots


def _validate_case(record):
    if not isinstance(record, dict) or frozenset(record) != CASE_KEYS:
        raise ArchiveError("invalid reviewed case")
    _, _, canonical = _time(record["time"])
    if canonical != record["time"]:
        raise ArchiveError("invalid reviewed case")
    if not isinstance(record["request"], str) or not isinstance(record["query"], str):
        raise ArchiveError("invalid reviewed case")
    headers = record["headers"]
    if not isinstance(headers, dict) or any(not isinstance(key, str) or not isinstance(value, (str, int)) or isinstance(value, bool) for key, value in headers.items()):
        raise ArchiveError("invalid reviewed case")
    if not _is_int(record["status"]) or not 100 <= record["status"] <= 599:
        raise ArchiveError("invalid reviewed case")
    if not _is_int(record["retainedBytes"]) or not 0 <= record["retainedBytes"] <= MAX_RECORD_BYTES:
        raise ArchiveError("invalid reviewed case")
    final = record["finalUser"]
    if final is not None:
        if (not isinstance(final, dict) or frozenset(final) != {"field", "text", "characters"} or
                not isinstance(final["field"], str) or not isinstance(final["text"], str) or
                not _is_int(final["characters"]) or final["characters"] < 0):
            raise ArchiveError("invalid reviewed case")
    try:
        json.dumps(record["body"], ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ArchiveError("invalid reviewed case") from exc


def _reviewed_cases(findings):
    result = []
    for day, slug, approved_sha256 in CASES:
        path = Path(findings) / day / f"{slug}.requests.json"
        data = _regular_bytes(path, MAX_CASE_BYTES)
        if hashlib.sha256(data).hexdigest() != approved_sha256:
            raise ArchiveError("reviewed ledger digest changed")
        ledger = _decode_json(data)
        if not isinstance(ledger, list):
            raise ArchiveError("invalid reviewed case")
        for record in ledger:
            _validate_case(record)
        result.append((slug, ledger))
    return result


def _fenced_json(value):
    text = json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}json\n{text}{fence}\n"


def _bulk_markdown(record):
    return (
        f"# Request {record['id']:06d}\n\n"
        "Sanitized public projection. Raw addresses, headers, query values, credentials, targets, and unreviewed text are not published.\n\n"
        + _fenced_json(record)
    )


def _case_markdown(slug, number, record):
    return (
        f"# Reviewed case request {number:06d}\n\n"
        f"Reviewed projection from case `{slug}`. Text below is inert JSON from the existing reviewed ledger.\n\n"
        + _fenced_json(record)
    )


def _zip_write(archive, name, data):
    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    archive.writestr(info, data)


def _replace_asset(source, target):
    if target.is_symlink() or target.is_file():
        target.unlink()
    elif target.is_dir():
        shutil.rmtree(target)
    elif os.path.lexists(target):
        raise ArchiveError("invalid output asset")
    os.replace(source, target)


def render(data, findings, output):
    snapshots = _validated_data(data)
    cases = _reviewed_cases(findings)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.render-", dir=output.parent))
    bulk_count = sum(len(records) for _, _, records in snapshots)
    case_count = sum(len(records) for _, records in cases)
    try:
        (stage / "data").mkdir()
        (stage / "requests" / "cases").mkdir(parents=True)
        for date_value, _, records in snapshots:
            _dump_snapshot(stage / "data" / f"{date_value}.json", date_value, records)

        with zipfile.ZipFile(stage / "requests.zip", "w") as archive:
            for date_value, _, records in snapshots:
                directory = stage / "requests" / date_value
                directory.mkdir()
                for record in records:
                    relative = f"requests/{date_value}/request-{record['id']:06d}.md"
                    content = _bulk_markdown(record).encode("utf-8")
                    (stage / relative).write_bytes(content)
                    _zip_write(archive, relative, content)
            for slug, records in cases:
                directory = stage / "requests" / "cases" / slug
                directory.mkdir()
                for number, record in enumerate(records, 1):
                    relative = f"requests/cases/{slug}/request-{number:06d}.md"
                    content = _case_markdown(slug, number, record).encode("utf-8")
                    (stage / relative).write_bytes(content)
                    _zip_write(archive, relative, content)
            coverage = (
                "# Coverage\n\n"
                f"This archive contains {bulk_count} sanitized bulk request projections across {len(snapshots)} UTC dates "
                f"and {case_count} separately reviewed case projections.\n\n"
                "A bulk document and a reviewed case document can describe the same observation; do not add their counts. "
                "Traffic not captured at the time, exact response bodies, and absent request bytes cannot be reconstructed.\n"
            ).encode("utf-8")
            _zip_write(archive, "COVERAGE.md", coverage)

        if os.path.lexists(output) and (output.is_symlink() or not output.is_dir()):
            raise ArchiveError("invalid render output")
        output.mkdir(parents=True, exist_ok=True)
        for name in ("data", "requests", "requests.zip"):
            _replace_asset(stage / name, output / name)
        return {"bulk": bulk_count, "cases": case_count, "days": len(snapshots)}
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect")
    collect_parser.add_argument("--archive-root", required=True)
    collect_parser.add_argument("--out", required=True)
    collect_parser.add_argument("--own", required=True)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--data", required=True)
    verify_parser.add_argument("--findings", required=True)
    render_parser = commands.add_parser("render")
    render_parser.add_argument("--data", required=True)
    render_parser.add_argument("--findings", required=True)
    render_parser.add_argument("--out", required=True)
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.command == "collect":
            if not _own_addresses(args.own):
                raise ArchiveError("operator exclusion addresses required")
            result = collect(args.archive_root, args.out, args.own)
        elif args.command == "verify":
            snapshots = _validated_data(args.data)
            cases = _reviewed_cases(args.findings)
            result = {"days": len(snapshots), "cases": sum(len(rows) for _, rows in cases)}
        else:
            result = render(args.data, args.findings, args.out)
    except (ArchiveError, OSError, ValueError, TypeError, RecursionError, zipfile.BadZipFile):
        print(f"request-archive: {args.command} failed", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
