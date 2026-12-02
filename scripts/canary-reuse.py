#!/usr/bin/env python3
"""Track reuse of issued fake secrets across captured requests."""

import argparse
import base64
from datetime import datetime
import glob
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys


UTC_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+]00:00)$")
JWT_PATTERN = re.compile(r"^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$")
BEARER_PREFIX = re.compile(r"^Bearer\s+", re.IGNORECASE)
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{12,}")
COOKIE_TOKEN = re.compile(r"\btoken=([^;\s]+)")


def _utc_datetime(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _parse_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"warning: {path}:{line_num}: {exc}", file=sys.stderr)


def _fingerprint(value):
    if len(value) <= 10:
        return value[:6] + "…"
    return value[:6] + "…" + value[-4:]


def _check_jwt_signature(token, secret):
    match = JWT_PATTERN.match(token)
    if not match:
        return False
    
    header_b64, payload_b64, signature_b64 = match.groups()
    
    try:
        header = json.loads(base64.urlsafe_b64decode(header_b64 + "=="))
        if header.get("alg") != "HS256":
            return False
    except Exception:
        return False
    
    message = f"{header_b64}.{payload_b64}".encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).digest()
    
    try:
        actual = base64.urlsafe_b64decode(signature_b64 + "==")
        return hmac.compare_digest(expected, actual)
    except Exception:
        return False


def _extract_bearer_token(value):
    cleaned = BEARER_PREFIX.sub("", value)
    return cleaned if JWT_PATTERN.match(cleaned) else None


def _extract_cookie_token(value):
    match = COOKIE_TOKEN.search(value)
    if match:
        token = match.group(1)
        return token if JWT_PATTERN.match(token) else None
    return None


def _is_webui_secret(secret, port):
    if port != 3000:
        return False
    cleaned = secret.replace("_", "").replace("-", "")
    return len(cleaned) >= 20 and cleaned.isalnum()


def _build_token_index(loot_values):
    token_to_values = {}
    for value in loot_values:
        tokens = TOKEN_PATTERN.findall(value)
        for token in tokens:
            if token not in token_to_values:
                token_to_values[token] = []
            token_to_values[token].append(value)
    return token_to_values


def _make_reuse(issued, rec, where, matched_secret):
    reuse = {
        "issued_at": issued["time"],
        "issued_peer": issued["peer"],
        "issued_port": issued["port"],
        "issued_route": issued["route"],
        "used_at": rec["time"],
        "used_peer": rec.get("peer", ""),
        "same_peer": rec.get("peer", "") == issued["peer"],
        "used_port": rec.get("port"),
        "used_route": rec.get("route", ""),
        "method": rec.get("method", ""),
        "where": where,
        "fingerprint": _fingerprint(matched_secret),
    }
    if "request_id" in issued:
        reuse["issued_request_id"] = issued["request_id"]
    if "request_id" in rec:
        reuse["used_request_id"] = rec["request_id"]
    if "response_write" in issued:
        reuse["issued_response_write"] = issued["response_write"]
    if "response_sha256" in issued:
        reuse["issued_response_sha256"] = issued["response_sha256"]
    return reuse


def _find_reuses(records):
    records = sorted(
        (rec for rec in records if rec.get("time") and UTC_TIME.match(rec["time"])),
        key=lambda rec: _utc_datetime(rec["time"]),
    )
    
    loot_index = {}
    for rec in records:
        time_val = rec.get("time")
        if not time_val or not UTC_TIME.match(time_val):
            continue
        
        peer = rec.get("peer", "")
        port = rec.get("port")
        route = rec.get("route", "")
        method = rec.get("method", "")
        target = rec.get("target", "")
        path = target.split("?", 1)[0] if target else ""
        
        loot = rec.get("loot", [])
        for secret in loot:
            if secret and secret not in loot_index:
                loot_index[secret] = {
                    "time": time_val,
                    "sort_time": _utc_datetime(time_val),
                    "peer": peer,
                    "port": port,
                    "route": route,
                    "method": method,
                    "path": path,
                }
                for field in ("request_id", "response_write", "response_sha256"):
                    if field in rec:
                        loot_index[secret][field] = rec[field]
    
    token_index = _build_token_index(loot_index.keys())
    
    webui_secrets = {s for s, info in loot_index.items() if _is_webui_secret(s, info["port"])}
    
    checked_jwts = {}
    
    reuses = []
    for rec in records:
        time_val = rec.get("time")
        if not time_val or not UTC_TIME.match(time_val):
            continue
        
        peer = rec.get("peer", "")
        port = rec.get("port")
        route = rec.get("route", "")
        method = rec.get("method", "")
        target = rec.get("target", "")
        headers = rec.get("headers", [])
        body = rec.get("body", "")
        record_time = _utc_datetime(time_val)
        
        candidates = set()
        
        for name, value in headers:
            for token in TOKEN_PATTERN.findall(value):
                for secret in token_index.get(token, []):
                    candidates.add(secret)
        
        for token in TOKEN_PATTERN.findall(target):
            for secret in token_index.get(token, []):
                candidates.add(secret)
        
        if body:
            for token in TOKEN_PATTERN.findall(body):
                for secret in token_index.get(token, []):
                    candidates.add(secret)
        
        for secret in candidates:
            issued = loot_index[secret]
            if record_time <= issued["sort_time"]:
                continue
            
            found_in = []
            
            for name, value in headers:
                if secret in value:
                    found_in.append(("header:" + name, secret))
                else:
                    for token in TOKEN_PATTERN.findall(value):
                        if token in secret:
                            found_in.append(("header:" + name, secret))
                            break
            
            if secret in target:
                found_in.append(("target", secret))
            else:
                for token in TOKEN_PATTERN.findall(target):
                    if token in secret:
                        found_in.append(("target", secret))
                        break
            
            if secret in body:
                found_in.append(("body", secret))
            else:
                for token in TOKEN_PATTERN.findall(body):
                    if token in secret:
                        found_in.append(("body", secret))
                        break
            
            for where, matched_secret in found_in:
                reuses.append(_make_reuse(issued, rec, where, matched_secret))
        
        bearer_jwts = set()
        for name, value in headers:
            if name.lower() == "authorization":
                token = _extract_bearer_token(value)
                if token:
                    bearer_jwts.add(token)
            elif name.lower() == "cookie":
                token = _extract_cookie_token(value)
                if token:
                    bearer_jwts.add(token)
        
        for jwt_token in bearer_jwts:
            if jwt_token in checked_jwts:
                matched_secret = checked_jwts[jwt_token]
                if matched_secret:
                    issued = loot_index[matched_secret]
                    if record_time > issued["sort_time"]:
                        reuses.append(_make_reuse(issued, rec, "jwt-signed-with", matched_secret))
            else:
                matched_secret = None
                for secret in webui_secrets:
                    issued = loot_index[secret]
                    if record_time <= issued["sort_time"]:
                        continue
                    
                    if _check_jwt_signature(jwt_token, secret):
                        matched_secret = secret
                        reuses.append(_make_reuse(issued, rec, "jwt-signed-with", matched_secret))
                        break
                checked_jwts[jwt_token] = matched_secret
    
    return loot_index, reuses


def _build_timelines(records):
    engagements = {}
    for rec in records:
        time_val = rec.get("time")
        if not time_val or not UTC_TIME.match(time_val):
            continue
        for observation in rec.get("engagements", []):
            engagement_id = observation.get("id")
            if not engagement_id:
                continue
            engagement = engagements.setdefault(engagement_id, {"events": [], "state_limited": False})
            event = {"time": time_val, "_sort_time": _utc_datetime(time_val)}
            if "request_id" in rec:
                event["request_id"] = rec["request_id"]
            event["event"] = observation.get("event", "")
            for field in ("route", "port", "response_write", "response_sha256"):
                if field in rec:
                    event[field] = rec[field]
            for field in ("issued_request_id", "prerequisite", "peer_change"):
                if field in observation:
                    event[field] = observation[field]
            engagement["events"].append(event)
            if observation.get("state") == "state_limited":
                engagement["state_limited"] = True

    timelines = []
    for engagement_id in sorted(engagements):
        engagement = engagements[engagement_id]
        events = engagement["events"]
        events.sort(key=lambda event: (
            event["_sort_time"],
            event.get("request_id", ""),
            json.dumps({k: v for k, v in event.items() if k != "_sort_time"}, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        ))
        for event in events:
            del event["_sort_time"]
        timelines.append({
            "engagement_id": engagement_id,
            "first_seen": events[0]["time"],
            "last_seen": events[-1]["time"],
            "event_count": len(events),
            "state_limited": engagement["state_limited"],
            "events": events,
        })
    return timelines


def _print_table(reuses):
    if not reuses:
        print("No reuse found.")
        return
    
    for r in reuses:
        same = "same" if r["same_peer"] else "other"
        print(
            f"{r['issued_at'][:19]} {r['issued_peer']:15} :{r['issued_port']:<5} {r['issued_route']:30} | "
            f"{r['used_at'][:19]} {r['used_peer']:15} {same:5} :{r['used_port']:<5} "
            f"{r['method']:6} {r['used_route']:30} {r['where']:20} {r['fingerprint']}"
        )


def _print_json(reuses):
    for r in reuses:
        print(json.dumps(r, ensure_ascii=False, separators=(",", ":")))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "files",
        nargs="*",
        help="capture files or glob patterns (default: ~/.local/share/attackbox-evidence/var/lib/attackbox-public-capture/requests/capture-*.jsonl)",
    )
    parser.add_argument("--json", action="store_true", help="output JSONL instead of text table")
    parser.add_argument("--timelines", action="store_true", help="output per-engagement timelines as JSONL")
    
    args = parser.parse_args(argv)
    
    if args.files:
        paths = []
        for pattern in args.files:
            expanded = glob.glob(os.path.expanduser(pattern))
            if expanded:
                paths.extend(expanded)
            elif os.path.exists(pattern):
                paths.append(pattern)
        if not paths:
            print("error: no files found", file=sys.stderr)
            return 1
    else:
        default = os.path.expanduser(
            "~/.local/share/attackbox-evidence/var/lib/attackbox-public-capture/requests/capture-*.jsonl"
        )
        paths = sorted(glob.glob(default))
        if not paths:
            print(f"error: no capture files at {default}", file=sys.stderr)
            return 1
    
    records = []
    for path in paths:
        records.extend(_parse_jsonl(path))

    if args.timelines:
        _print_json(_build_timelines(records))
        return 0
    
    loot_index, reuses = _find_reuses(records)
    
    if args.json:
        _print_json(reuses)
    else:
        _print_table(reuses)
    
    reused_values = len(set((r["issued_at"], r["issued_peer"], r["fingerprint"]) for r in reuses))
    print(
        f"\nIssued values: {len(loot_index)}, reused values: {reused_values}",
        file=sys.stderr if args.json else sys.stdout,
    )
    
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
