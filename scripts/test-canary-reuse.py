#!/usr/bin/env python3
"""Test canary-reuse.py with synthetic data."""

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time


def _make_jwt(secret, payload):
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    message = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).digest()
    signature_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"{header_b64}.{payload_b64}.{signature_b64}"


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


def test_basic_reuse():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture.jsonl")
        
        secret1 = "sk-test1234567890123456"
        secret2 = "sk-other1234567890abcdef"
        
        records = [
            {
                "time": "2026-11-29T10:00:00Z",
                "peer": "203.0.113.5",
                "method": "GET",
                "target": "/api/keys",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/keys",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret1],
            },
            {
                "time": "2026-11-29T10:01:00Z",
                "peer": "203.0.113.5",
                "method": "POST",
                "target": "/api/chat",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/chat",
                "status": 200,
                "port": 4000,
                "headers": [["Authorization", f"Bearer {secret1}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
            {
                "time": "2026-11-29T10:02:00Z",
                "peer": "198.51.100.10",
                "method": "GET",
                "target": f"/api/models?key={secret1}",
                "host": "example.com",
                "user_agent": "python-requests/2.31",
                "route": "/api/models",
                "status": 200,
                "port": 8080,
                "headers": [["User-Agent", "python-requests/2.31"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
            {
                "time": "2026-11-29T10:03:00Z",
                "peer": "203.0.113.20",
                "method": "POST",
                "target": "/api/generate",
                "host": "example.com",
                "user_agent": "Go-http-client/1.1",
                "route": "/api/generate",
                "status": 200,
                "port": 11434,
                "headers": [["Content-Type", "application/json"]],
                "body": f'{{"model":"llama2","key":"{secret1}"}}',
                "body_bytes": 100,
                "loot": [],
            },
            {
                "time": "2026-11-29T10:04:00Z",
                "peer": "198.51.100.25",
                "method": "GET",
                "target": "/api/status",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/status",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret2],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: basic_reuse exited {result.returncode}")
            print(result.stderr)
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) != 3:
            print(f"FAIL: basic_reuse expected 3 reuses, got {len(lines)}")
            print(result.stdout)
            return False
        
        reuses = [json.loads(line) for line in lines]
        
        header_reuse = next((r for r in reuses if r["where"] == "header:Authorization"), None)
        if not header_reuse or header_reuse["same_peer"] != True:
            print("FAIL: basic_reuse missing same-peer header reuse")
            return False
        
        target_reuse = next((r for r in reuses if r["where"] == "target"), None)
        if not target_reuse or target_reuse["same_peer"] != False:
            print("FAIL: basic_reuse missing different-peer target reuse")
            return False
        
        body_reuse = next((r for r in reuses if r["where"] == "body"), None)
        if not body_reuse:
            print("FAIL: basic_reuse missing body reuse")
            return False
        
        if "Issued values: 2" not in result.stderr:
            print(f"FAIL: basic_reuse wrong summary: {result.stderr}")
            return False
        
        print("PASS: basic_reuse")
        return True


def test_jwt_signature():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture.jsonl")
        
        secret = "my-webui-secret-key-12345"
        jwt_token = _make_jwt(secret, {"sub": "user123", "exp": 1234567890})
        
        records = [
            {
                "time": "2026-11-29T11:00:00Z",
                "peer": "203.0.113.100",
                "method": "GET",
                "target": "/api/config/export",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/config/export",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret],
            },
            {
                "time": "2026-11-29T11:01:00Z",
                "peer": "203.0.113.100",
                "method": "GET",
                "target": "/api/users",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/users",
                "status": 200,
                "port": 3000,
                "headers": [["Authorization", f"Bearer {jwt_token}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: jwt_signature exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        reuses = [json.loads(line) for line in lines]
        
        jwt_reuse = next((r for r in reuses if r["where"] == "jwt-signed-with"), None)
        if not jwt_reuse:
            print("FAIL: jwt_signature missing JWT signature match")
            print(result.stdout)
            return False
        
        print("PASS: jwt_signature")
        return True


def test_no_false_positives():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture.jsonl")
        
        secret = "sk-early1234567890abcdef"
        
        records = [
            {
                "time": "2026-11-29T12:00:00Z",
                "peer": "203.0.113.50",
                "method": "POST",
                "target": "/api/chat",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/chat",
                "status": 200,
                "port": 4000,
                "headers": [["Authorization", f"Bearer {secret}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
            {
                "time": "2026-11-29T12:01:00Z",
                "peer": "203.0.113.50",
                "method": "GET",
                "target": "/api/keys",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/keys",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: no_false_positives exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) > 0:
            print(f"FAIL: no_false_positives found reuse before issuance: {lines}")
            return False
        
        if "Issued values: 1" not in result.stderr or "reused values: 0" not in result.stderr:
            print(f"FAIL: no_false_positives wrong summary: {result.stderr}")
            return False
        
        print("PASS: no_false_positives")
        return True


def test_issuing_record_not_counted():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture.jsonl")
        
        secret = "sk-issue1234567890123456"
        
        records = [
            {
                "time": "2026-11-29T13:00:00Z",
                "peer": "203.0.113.75",
                "method": "GET",
                "target": f"/api/keys?include={secret}",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/keys",
                "status": 200,
                "port": 3000,
                "headers": [["X-Key", secret]],
                "body": f'{{"key":"{secret}"}}',
                "body_bytes": 100,
                "loot": [secret],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: issuing_record_not_counted exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) > 0:
            print(f"FAIL: issuing_record_not_counted should not count the issuing record: {lines}")
            return False
        
        print("PASS: issuing_record_not_counted")
        return True


def test_files_out_of_order():
    with tempfile.TemporaryDirectory() as tmpdir:
        file1 = os.path.join(tmpdir, "capture-later.jsonl")
        file2 = os.path.join(tmpdir, "capture-earlier.jsonl")
        
        secret = "sk-outoforder1234567890"
        
        later_records = [
            {
                "time": "2026-11-29T14:02:00Z",
                "peer": "203.0.113.80",
                "method": "POST",
                "target": "/api/chat",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/chat",
                "status": 200,
                "port": 4000,
                "headers": [["Authorization", f"Bearer {secret}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
        ]
        
        earlier_records = [
            {
                "time": "2026-11-29T14:00:00Z",
                "peer": "203.0.113.80",
                "method": "GET",
                "target": "/api/keys",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/keys",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret],
            },
        ]
        
        _write_jsonl(file1, later_records)
        _write_jsonl(file2, earlier_records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", file1, file2],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: files_out_of_order exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) != 1:
            print(f"FAIL: files_out_of_order expected 1 reuse, got {len(lines)}")
            print(result.stdout)
            return False
        
        reuse = json.loads(lines[0])
        if reuse["issued_at"] != "2026-11-29T14:00:00Z" or reuse["used_at"] != "2026-11-29T14:02:00Z":
            print(f"FAIL: files_out_of_order wrong times: {reuse}")
            return False
        
        print("PASS: files_out_of_order")
        return True


def test_reuse_before_issuance_in_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        file1 = os.path.join(tmpdir, "capture-reuse.jsonl")
        file2 = os.path.join(tmpdir, "capture-issue.jsonl")
        
        secret = "sk-filereorder1234567890"
        
        reuse_records = [
            {
                "time": "2026-11-29T15:02:00Z",
                "peer": "198.51.100.90",
                "method": "GET",
                "target": f"/api/status?token={secret}",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/status",
                "status": 200,
                "port": 8080,
                "headers": [["User-Agent", "curl/8.0"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
        ]
        
        issue_records = [
            {
                "time": "2026-11-29T15:00:00Z",
                "peer": "198.51.100.90",
                "method": "GET",
                "target": "/.env",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/.env",
                "status": 200,
                "port": 11434,
                "headers": [["Content-Type", "text/plain"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret],
            },
        ]
        
        _write_jsonl(file1, reuse_records)
        _write_jsonl(file2, issue_records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", file1, file2],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: reuse_before_issuance_in_file exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) != 1:
            print(f"FAIL: reuse_before_issuance_in_file expected 1 reuse, got {len(lines)}")
            print(result.stdout)
            return False
        
        reuse = json.loads(lines[0])
        if reuse["where"] != "target":
            print(f"FAIL: reuse_before_issuance_in_file wrong location: {reuse}")
            return False
        
        print("PASS: reuse_before_issuance_in_file")
        return True


def test_scale():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture-scale.jsonl")
        
        num_values = 5000
        num_records = 50000
        
        secrets = [f"sk-scale{i:010d}abcdef{i%100:02d}" for i in range(num_values)]
        
        records = []
        
        for i, secret in enumerate(secrets):
            records.append({
                "time": f"2026-11-29T{(i//3600)%24:02d}:{(i//60)%60:02d}:{i%60:02d}Z",
                "peer": f"203.0.113.{i % 256}",
                "method": "GET",
                "target": "/.env",
                "host": "example.com",
                "user_agent": "scanner",
                "route": "/.env",
                "status": 200,
                "port": 11434,
                "headers": [["User-Agent", "scanner"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret],
            })
        
        for i in range(num_values, num_records):
            reused_secret = secrets[i % num_values]
            records.append({
                "time": f"2026-11-29T{(i//3600)%24:02d}:{(i//60)%60:02d}:{i%60:02d}Z",
                "peer": f"198.51.100.{i % 256}",
                "method": "POST",
                "target": "/api/chat",
                "host": "example.com",
                "user_agent": "curl",
                "route": "/api/chat",
                "status": 200,
                "port": 4000,
                "headers": [["Authorization", f"Bearer {reused_secret}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            })
        
        _write_jsonl(capture, records)
        
        start = time.time()
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        elapsed = time.time() - start
        
        if result.returncode != 0:
            print(f"FAIL: scale exited {result.returncode}")
            return False
        
        if elapsed > 5.0:
            print(f"FAIL: scale took {elapsed:.1f}s (expected <5s)")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) != num_records - num_values:
            print(f"FAIL: scale expected {num_records - num_values} reuses, got {len(lines)}")
            return False
        
        print(f"PASS: scale ({elapsed:.2f}s, {num_records} records, {num_values} values)")
        return True


def test_jwt_cookie():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture.jsonl")
        
        secret = "abcd1234567890efgh1234567890ij"
        jwt_token = _make_jwt(secret, {"sub": "user456", "exp": 1234567890})
        
        records = [
            {
                "time": "2026-11-29T16:00:00Z",
                "peer": "203.0.113.110",
                "method": "GET",
                "target": "/api/config/export",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/config/export",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [secret],
            },
            {
                "time": "2026-11-29T16:01:00Z",
                "peer": "203.0.113.110",
                "method": "GET",
                "target": "/api/users",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/users",
                "status": 200,
                "port": 3000,
                "headers": [["Cookie", f"session=abc123; token={jwt_token}; other=value"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: jwt_cookie exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        reuses = [json.loads(line) for line in lines]
        
        jwt_reuse = next((r for r in reuses if r["where"] == "jwt-signed-with"), None)
        if not jwt_reuse:
            print("FAIL: jwt_cookie missing JWT signature match from cookie")
            print(result.stdout)
            return False
        
        print("PASS: jwt_cookie")
        return True


def test_database_url_password():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture.jsonl")
        
        db_password = "mydbpassword123456"
        db_url = "postgresql://user:" + db_password + "@localhost:5432/dbname"
        
        records = [
            {
                "time": "2026-11-29T17:00:00Z",
                "peer": "203.0.113.120",
                "method": "GET",
                "target": "/.env",
                "host": "example.com",
                "user_agent": "scanner",
                "route": "/.env",
                "status": 200,
                "port": 11434,
                "headers": [["User-Agent", "scanner"]],
                "body": "",
                "body_bytes": 0,
                "loot": [db_url],
            },
            {
                "time": "2026-11-29T17:01:00Z",
                "peer": "203.0.113.120",
                "method": "POST",
                "target": "/api/login",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/login",
                "status": 200,
                "port": 3000,
                "headers": [["Authorization", f"Bearer {db_password}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: database_url_password exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        if len(lines) != 1:
            print(f"FAIL: database_url_password expected 1 reuse, got {len(lines)}")
            print(result.stdout)
            return False
        
        reuse = json.loads(lines[0])
        if reuse["where"] != "header:Authorization":
            print(f"FAIL: database_url_password wrong location: {reuse}")
            return False
        
        print("PASS: database_url_password")
        return True


def test_jwt_webui_only():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture-jwt.jsonl")
        
        webui_secret = "abcd1234567890efgh1234567890ij"
        other_secret = "sk-notawebuisecret1234567890"
        jwt_token = _make_jwt(webui_secret, {"sub": "test"})
        
        records = [
            {
                "time": "2026-11-29T18:00:00Z",
                "peer": "203.0.113.130",
                "method": "GET",
                "target": "/api/config/export",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/config/export",
                "status": 200,
                "port": 3000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [webui_secret],
            },
            {
                "time": "2026-11-29T18:00:01Z",
                "peer": "203.0.113.131",
                "method": "GET",
                "target": "/api/keys",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/keys",
                "status": 200,
                "port": 4000,
                "headers": [["Content-Type", "application/json"]],
                "body": "",
                "body_bytes": 0,
                "loot": [other_secret],
            },
            {
                "time": "2026-11-29T18:01:00Z",
                "peer": "203.0.113.130",
                "method": "GET",
                "target": "/api/users",
                "host": "example.com",
                "user_agent": "curl/8.0",
                "route": "/api/users",
                "status": 200,
                "port": 3000,
                "headers": [["Authorization", f"Bearer {jwt_token}"]],
                "body": "",
                "body_bytes": 0,
                "loot": [],
            },
        ]
        
        _write_jsonl(capture, records)
        
        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        
        if result.returncode != 0:
            print(f"FAIL: jwt_webui_only exited {result.returncode}")
            return False
        
        lines = [line for line in result.stdout.strip().split("\n") if line and not line.startswith("Issued")]
        reuses = [json.loads(line) for line in lines]
        
        jwt_reuse = next((r for r in reuses if r["where"] == "jwt-signed-with"), None)
        if not jwt_reuse:
            print("FAIL: jwt_webui_only missing JWT match for WEBUI_SECRET_KEY")
            print(result.stdout)
            return False
        
        if jwt_reuse["fingerprint"] != "abcd12…90ij":
            print(f"FAIL: jwt_webui_only wrong secret matched: {jwt_reuse['fingerprint']}")
            return False
        
        print("PASS: jwt_webui_only")
        return True


def test_linked_reuse_metadata():
    with tempfile.TemporaryDirectory() as tmpdir:
        capture = os.path.join(tmpdir, "capture-linked.jsonl")
        linked_secret = "sk-linked1234567890abcdef"
        legacy_secret = "sk-legacy1234567890abcdef"
        fractional_secret = "sk-fractional1234567890"
        response_sha256 = "a" * 64
        records = [
            {
                "time": "2026-11-29T19:00:00Z",
                "request_id": "req-issue",
                "peer": "203.0.113.140",
                "method": "GET",
                "target": "/.env",
                "route": "/.env",
                "port": 11434,
                "headers": [],
                "body": "",
                "loot": [linked_secret],
                "response_write": "partial_local_write",
                "response_sha256": response_sha256,
            },
            {
                "time": "2026-11-29T19:01:00Z",
                "request_id": "req-use",
                "peer": "203.0.113.141",
                "method": "POST",
                "target": "/api/chat",
                "route": "/api/chat",
                "port": 4000,
                "headers": [["Authorization", f"Bearer {linked_secret}"]],
                "body": "",
                "loot": [],
            },
            {
                "time": "2026-11-29T19:02:00Z",
                "peer": "203.0.113.142",
                "method": "GET",
                "target": "/.env",
                "route": "/.env",
                "port": 11434,
                "headers": [],
                "body": "",
                "loot": [legacy_secret],
            },
            {
                "time": "2026-11-29T19:03:00Z",
                "peer": "203.0.113.143",
                "method": "POST",
                "target": "/api/chat",
                "route": "/api/chat",
                "port": 4000,
                "headers": [["Authorization", f"Bearer {legacy_secret}"]],
                "body": "",
                "loot": [],
            },
            {
                "time": "2026-11-29T19:04:00Z",
                "peer": "203.0.113.143",
                "method": "POST",
                "target": "/api/chat",
                "route": "/api/chat",
                "port": 4000,
                "headers": [["Authorization", f"Bearer {fractional_secret}"]],
                "body": "",
                "loot": [],
            },
            {
                "time": "2026-11-29T19:04:00.1Z",
                "peer": "203.0.113.143",
                "method": "GET",
                "target": "/.env",
                "route": "/.env",
                "port": 11434,
                "headers": [],
                "body": "",
                "loot": [fractional_secret],
            },
        ]
        _write_jsonl(capture, records)

        result = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--json", capture],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            print(f"FAIL: linked_reuse_metadata exited {result.returncode}: {result.stderr}")
            return False
        reuses = [json.loads(line) for line in result.stdout.splitlines()]
        if len(reuses) != 2:
            print(f"FAIL: linked_reuse_metadata expected 2 reuses: {result.stdout}")
            return False
        linked = next(r for r in reuses if r["used_at"] == "2026-11-29T19:01:00Z")
        expected = {
            "issued_request_id": "req-issue",
            "used_request_id": "req-use",
            "issued_response_write": "partial_local_write",
            "issued_response_sha256": response_sha256,
        }
        if any(linked.get(key) != value for key, value in expected.items()):
            print(f"FAIL: linked_reuse_metadata missing linked evidence: {linked}")
            return False
        legacy = next(r for r in reuses if r["used_at"] == "2026-11-29T19:03:00Z")
        if any(key in legacy for key in expected):
            print(f"FAIL: linked_reuse_metadata changed legacy JSON shape: {legacy}")
            return False

        table = subprocess.run(
            ["python3", "scripts/canary-reuse.py", capture],
            capture_output=True,
            text=True,
        )
        if table.returncode != 0 or table.stdout.count("header:Authorization") != 2:
            print(f"FAIL: linked_reuse_metadata changed default table: {table.stdout} {table.stderr}")
            return False
        timelines = subprocess.run(
            ["python3", "scripts/canary-reuse.py", "--timelines", capture],
            capture_output=True,
            text=True,
        )
        if timelines.returncode != 0 or timelines.stdout:
            print(f"FAIL: linked_reuse_metadata legacy timelines not empty: {timelines.stdout}")
            return False

        print("PASS: linked_reuse_metadata")
        return True


def test_timelines():
    with tempfile.TemporaryDirectory() as tmpdir:
        file1 = os.path.join(tmpdir, "capture-one.jsonl")
        file2 = os.path.join(tmpdir, "capture-two.jsonl")
        secret = "sk-timeline-secret-1234567890"
        credential = "timeline-credential-1234567890"
        records1 = [
            {
                "time": "2026-11-29T20:00:02Z",
                "request_id": "req-b-002",
                "route": "/second",
                "port": 4000,
                "headers": [["Authorization", f"Bearer {credential}"]],
                "body": credential,
                "response_write": "unknown",
                "response_sha256": "c" * 64,
                "engagements": [{
                    "id": "eng-b",
                    "event": "credential_presented",
                    "issued_request_id": "req-b-001",
                    "prerequisite": "prerequisite_not_finalized",
                    "peer_change": True,
                }],
            },
            {
                "time": "2026-11-29T20:00:00.1Z",
                "request_id": "req-a-002",
                "route": "/retry",
                "port": 3000,
                "engagements": [{"id": "eng-a", "event": "credential_presented"}],
            },
            {
                "time": "2026-11-29T20:00:01Z",
                "request_id": "req-b-001",
                "route": "/first",
                "port": 3000,
                "loot": [secret],
                "response_write": "partial_local_write",
                "response_sha256": "b" * 64,
                "engagements": [{
                    "id": "eng-b",
                    "event": "loot_issued",
                    "issued_request_id": "req-b-001",
                    "state": "state_limited",
                }],
            },
        ]
        records2 = [{
            "time": "2026-11-29T20:00:00Z",
            "request_id": "req-a-001",
            "route": "/first",
            "port": 3000,
            "response_write": "complete_local_write",
            "response_sha256": "a" * 64,
            "engagements": [{"id": "eng-a", "event": "loot_issued"}],
        }]
        _write_jsonl(file1, records1)
        _write_jsonl(file2, records2)

        outputs = []
        for paths in ((file1, file2), (file2, file1)):
            result = subprocess.run(
                ["python3", "scripts/canary-reuse.py", "--timelines", *paths],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                print(f"FAIL: timelines exited {result.returncode}: {result.stderr}")
                return False
            outputs.append(result.stdout)
        if outputs[0] != outputs[1]:
            print("FAIL: timelines output depends on input file order")
            return False
        if secret in outputs[0] or credential in outputs[0]:
            print("FAIL: timelines exposed loot or credential values")
            return False

        timelines = [json.loads(line) for line in outputs[0].splitlines()]
        if [timeline["engagement_id"] for timeline in timelines] != ["eng-a", "eng-b"]:
            print(f"FAIL: timelines wrong engagement ordering: {timelines}")
            return False
        expected_top_level = {"engagement_id", "first_seen", "last_seen", "event_count", "state_limited", "events"}
        if any(set(timeline) != expected_top_level for timeline in timelines):
            print(f"FAIL: timelines wrong top-level fields: {timelines}")
            return False
        first, second = timelines
        if (first["first_seen"], first["last_seen"], first["event_count"], first["state_limited"]) != (
            "2026-11-29T20:00:00Z", "2026-11-29T20:00:00.1Z", 2, False
        ):
            print(f"FAIL: timelines wrong first engagement summary: {first}")
            return False
        if [event["request_id"] for event in first["events"]] != ["req-a-001", "req-a-002"]:
            print(f"FAIL: timelines not sorted by request ID for equal times: {first}")
            return False
        if (second["first_seen"], second["last_seen"], second["event_count"], second["state_limited"]) != (
            "2026-11-29T20:00:01Z", "2026-11-29T20:00:02Z", 2, True
        ):
            print(f"FAIL: timelines wrong second engagement summary: {second}")
            return False
        peer_event = second["events"][1]
        if (peer_event.get("peer_change") is not True or
                peer_event.get("prerequisite") != "prerequisite_not_finalized" or
                peer_event.get("issued_request_id") != "req-b-001"):
            print(f"FAIL: timelines lost peer change, prerequisite, or issuance link: {peer_event}")
            return False
        write_states = {event.get("response_write") for timeline in timelines for event in timeline["events"]}
        if write_states != {"complete_local_write", "partial_local_write", "unknown", None}:
            print(f"FAIL: timelines wrong write states: {write_states}")
            return False
        allowed_event_fields = {
            "time", "request_id", "event", "route", "port", "response_write",
            "response_sha256", "issued_request_id", "prerequisite", "peer_change",
        }
        if any(set(event) - allowed_event_fields for timeline in timelines for event in timeline["events"]):
            print("FAIL: timelines emitted fields outside the safe allowlist")
            return False

        print("PASS: timelines")
        return True


def main():
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    
    tests = [
        test_basic_reuse,
        test_jwt_signature,
        test_no_false_positives,
        test_issuing_record_not_counted,
        test_files_out_of_order,
        test_reuse_before_issuance_in_file,
        test_scale,
        test_jwt_cookie,
        test_database_url_password,
        test_jwt_webui_only,
        test_linked_reuse_metadata,
        test_timelines,
    ]
    
    passed = sum(1 for test in tests if test())
    total = len(tests)
    
    print(f"\n{passed}/{total} tests passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
