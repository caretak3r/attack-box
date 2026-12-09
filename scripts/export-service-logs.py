#!/usr/bin/env python3
"""Organize and export AttackBox service logs into findings/logs/.

Reads the local operator archive (~/.local/share/attackbox-evidence) and writes
clean, well-organized JSONL log files grouped by service:
  - findings/logs/http-gateway/<service>-<port>.jsonl  (all outside HTTP requests)
  - findings/logs/otel-connections/connections-YYYY-MM-DD.jsonl (pre-HTTP TCP/TLS spans)
  - findings/logs/falco/falco-YYYY-MM-DD.jsonl         (host Falco runtime alerts)
  - findings/logs/README.md                            (auto-generated index)

Scrubs real IPv4 addresses (replacing outside peers with consistent salted
Actor IDs and host IPs with <honeypot-ip>) and redacts credentials/private keys
so all files pass repository secret-scanning hooks cleanly.
"""

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import re
import runpy
import sys
from collections import Counter, defaultdict
from pathlib import Path

UTC = dt.timezone.utc
DEFAULT_ARCHIVE = Path.home() / '.local/share/attackbox-evidence'
REPO_ROOT = Path(__file__).resolve().parents[1]
LOGS_DIR = REPO_ROOT / 'findings' / 'logs'

SERVICE_SLUGS = {
    11434: ('ollama-11434', 'Ollama Local LLM Runtime'),
    4000: ('litellm-openai-4000', 'LiteLLM / OpenAI-Compatible Proxy'),
    3000: ('open-webui-3000', 'Open WebUI Self-Hosted Chat'),
    8000: ('vllm-8000', 'vLLM / FastAPI Inference Server'),
    8080: ('localai-gateway-8080', 'LocalAI / MCP Gateway'),
    8188: ('comfyui-8188', 'ComfyUI Diffusion Workflow Engine'),
    1234: ('lm-studio-1234', 'LM Studio Desktop Server'),
    8888: ('jupyter-8888', 'AI Lab / Jupyter Edge'),
    443: ('https-edge-443', 'HTTPS Reverse Proxy Edge'),
    80: ('http-edge-80', 'HTTP Plaintext Edge'),
}

# shortcut: keeps the first N records per client, service and UTC day, so one flood cannot grow a file without limit.
MAX_PER_CLIENT_DAY = 500
OMITTED_REPEATS = 0

SENSITIVE_HEADERS = {'authorization', 'x-api-key', 'cookie', 'set-cookie', 'proxy-authorization', 'x-auth-token'}

IPV4_RE = re.compile(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)')
# One scrubber and one relay rule for every public export, so a new rule cannot miss a file.
_telemetry = runpy.run_path(str(Path(__file__).with_name('export-findings-telemetry.py')))
_scrub_text, relay_presentation, relay_addresses = (_telemetry[k] for k in ('scrub_text', 'relay_presentation', 'relay_addresses'))

SALT = hashlib.sha256(b'attackbox-public-telemetry-v1').digest()
_PEER_CACHE: dict[str, str] = {}


def anon_peer(ip_str: str) -> str:
    h = _PEER_CACHE.get(ip_str)
    if h is None:
        h = 'actor-' + hashlib.sha256(SALT + ip_str.encode()).hexdigest()[:10]
        _PEER_CACHE[ip_str] = h
    return h


def scrub(text: str) -> str:
    return _scrub_text(text, max_len=sys.maxsize)


def scrub_headers(row: dict) -> dict:
    hdrs = {}
    raw = row.get('headers')
    if isinstance(raw, dict):
        for k, v in raw.items():
            kl = k.lower()
            val = ', '.join(str(x) for x in v) if isinstance(v, list) else str(v)
            if kl in SENSITIVE_HEADERS:
                hdrs[k] = '[redacted]'
            elif kl == 'host':
                hdrs[k] = IPV4_RE.sub('<honeypot-ip>', val)
            else:
                hdrs[k] = scrub(val)
    else:
        for k, fld in [('Host', 'host'), ('User-Agent', 'user_agent'), ('Content-Type', 'content_type')]:
            if row.get(fld):
                val = str(row[fld])
                hdrs[k] = IPV4_RE.sub('<honeypot-ip>', val) if k == 'Host' else scrub(val)
    return hdrs


def export_http_gateway(archive: Path, own_ips: set, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    req_dir = archive / 'var/lib/attackbox-public-capture/requests'
    global OMITTED_REPEATS
    buckets: dict[int, list[str]] = defaultdict(list)
    seen: Counter = Counter()
    files = sorted(req_dir.glob('capture-*.jsonl'))
    relay_counts = Counter()
    for f in files:
        with f.open('rb') as fh:
            for line in fh:
                row = json.loads(line)
                if relay_presentation(row):
                    try:
                        relay_counts[ipaddress.ip_address(row.get('peer', ''))] += 1
                    except ValueError:
                        pass
    relay_ips = relay_addresses(relay_counts)

    for f in files:
        with f.open('rb') as fh:
            for line in fh:
                row = json.loads(line)
                try:
                    ip = ipaddress.ip_address(row.get('peer', ''))
                except ValueError:
                    continue
                if ip in own_ips or not ip.is_global or ip.is_multicast:
                    continue
                port = int(row.get('port', 0) or 0)
                if port not in SERVICE_SLUGS:
                    port = 80
                day_key = (str(ip), port, str(row.get('time', ''))[:10])
                seen[day_key] += 1
                if seen[day_key] > MAX_PER_CLIENT_DAY:
                    OMITTED_REPEATS += 1
                    continue
                body = row.get('body', '') or ''
                rec = {
                    'time': row.get('time', ''),
                    'actor': anon_peer(str(ip)),
                    'port': port,
                    'method': row.get('method', ''),
                    'path': scrub(str(row.get('path', '') or '')),
                    'route': row.get('route', ''),
                    'probe': row.get('probe', ''),
                    'status': int(row.get('status', 0) or 0),
                    'content_length': int(row.get('content_length', 0) or 0),
                    'headers': scrub_headers(row),
                }
                if body and ip not in relay_ips:  # a relay's bodies are its users' text
                    rec['body'] = scrub(body)
                buckets[port].append(json.dumps(rec, separators=(',', ':'), ensure_ascii=False))

    manifest = []
    for port, (slug, desc) in SERVICE_SLUGS.items():
        lines = buckets.get(port, [])
        p = out_dir / f'{slug}.jsonl'
        p.write_text('\n'.join(lines) + ('\n' if lines else ''))
        manifest.append((f'http-gateway/{slug}.jsonl', desc, len(lines), p.stat().st_size))
    return manifest


def export_otel_connections(archive: Path, own_ips: set, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    # The collector rotates at 64 MB, so a flood moves spans out of traces.jsonl within hours.
    trace_files = sorted(archive.glob('var/lib/attackbox-evidence/public-otel/traces*.jsonl'))
    if not trace_files:
        return []

    by_day: dict[str, list[str]] = defaultdict(list)
    for trace_file in trace_files:
        with trace_file.open('rb') as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    doc = json.loads(line)
                except Exception:
                    continue
                for rs in doc.get('resourceSpans', []):
                    for ss in rs.get('scopeSpans', []):
                        for sp in ss.get('spans', []):
                            if sp.get('name') != 'public.connection':
                                continue
                            attrs = {}
                            for a in sp.get('attributes', []):
                                k = a.get('key', '')
                                v = a.get('value', {})
                                attrs[k] = v.get('stringValue') if 'stringValue' in v else v.get('intValue', '')
                            peer_str = str(attrs.get('client.address', ''))
                            try:
                                ip = ipaddress.ip_address(peer_str)
                            except ValueError:
                                continue
                            if ip in own_ips or not ip.is_global or ip.is_multicast:
                                continue
                            ns = int(sp.get('startTimeUnixNano', 0) or 0)
                            if ns <= 0:
                                continue
                            when = dt.datetime.fromtimestamp(ns / 1e9, UTC)
                            day = when.strftime('%Y-%m-%d')
                            rec = {
                                'time': when.isoformat().replace('+00:00', 'Z'),
                                'actor': anon_peer(str(ip)),
                                'port': int(attrs.get('server.port', 0) or 0),
                                'outcome': str(attrs.get('attackbox.connection.outcome', '')),
                                'tls_sni': scrub(str(attrs.get('attackbox.tls.sni', '') or '')),
                            }
                            by_day[day].append(json.dumps(rec, separators=(',', ':'), ensure_ascii=False))

    manifest = []
    for day in sorted(by_day):
        lines = by_day[day]
        p = out_dir / f'connections-{day}.jsonl'
        # Spans age out of the VPS; never replace a fuller day file with a partial one.
        if p.exists() and len(p.read_bytes().splitlines()) > len(lines):
            lines = p.read_text().splitlines()
        else:
            p.write_text('\n'.join(lines) + '\n')
        manifest.append((f'otel-connections/connections-{day}.jsonl', f'Pre-HTTP TCP/TLS connection spans ({day} UTC)', len(lines), p.stat().st_size))
    return manifest


def export_falco(archive: Path, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    falco_file = archive / 'var/log/falco-events.jsonl'
    if not falco_file.exists():
        return []

    by_day: dict[str, list[str]] = defaultdict(list)
    with falco_file.open('rb') as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            ts = row.get('time', '')
            if not ts or len(ts) < 10:
                continue
            day = ts[:10]
            if day < '2026-11-25':
                continue
            rec = {
                'time': ts,
                'priority': row.get('priority', ''),
                'rule': row.get('rule', ''),
                'source': row.get('source', ''),
                'tags': row.get('tags', []),
                'output': scrub(str(row.get('output', '') or '')),
            }
            by_day[day].append(json.dumps(rec, separators=(',', ':'), ensure_ascii=False))

    manifest = []
    for day in sorted(by_day):
        lines = by_day[day]
        p = out_dir / f'falco-{day}.jsonl'
        p.write_text('\n'.join(lines) + '\n')
        manifest.append((f'falco/falco-{day}.jsonl', f'Falco host runtime security alerts ({day} UTC)', len(lines), p.stat().st_size))
    return manifest


def fmt_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f'{n / (1024 * 1024):.2f} MB'
    return f'{n / 1024:.1f} KB'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument('--own', action='append', default=[], help='Operator/host IP to exclude')
    parser.add_argument('--out', type=Path, default=LOGS_DIR)
    args = parser.parse_args()

    own_ips = {ipaddress.ip_address(x) for x in args.own}
    if not own_ips:
        sys.exit('Pass --own <operator_ip> --own <host_ip>')

    # Pre-scan to exclude any IP that sent operator/acceptance/deploy-test traffic
    req_dir = args.archive / 'var/lib/attackbox-public-capture/requests'
    for f in sorted(req_dir.glob('capture-*.jsonl')):
        with f.open('rb') as fh:
            for line in fh:
                row = json.loads(line)
                try:
                    ip = ipaddress.ip_address(row.get('peer', ''))
                except ValueError:
                    continue
                ua = str(row.get('user_agent', '') or '')
                hdrs = row.get('headers') or {}
                if isinstance(hdrs, dict):
                    for k, v in hdrs.items():
                        if k.lower() == 'user-agent':
                            ua = ', '.join(v) if isinstance(v, list) else str(v)
                body = str(row.get('body', '') or '')
                if 'attackbox-deploy-test' in ua.lower() or 'attackbox-operator-acceptance' in ua.lower() or 'operator/check' in body.lower():
                    own_ips.add(ip)

    http_rows = export_http_gateway(args.archive, own_ips, args.out / 'http-gateway')
    otel_rows = export_otel_connections(args.archive, own_ips, args.out / 'otel-connections')
    falco_rows = export_falco(args.archive, args.out / 'falco')

    readme = [
        '# Organized Service Logs (AttackBox Honeypot)',
        '',
        'All outside-traffic and host-security logs collected from the AttackBox VPS, organized by service in newline-delimited JSON (`.jsonl`). Source/host IPs are replaced with consistent salted actor IDs (`actor-xxxxxxxxxx`) and `<honeypot-ip>`, and authorization headers / private keys are scrubbed to `[redacted]` / `[redacted-secret]`.',
        '',
        '## 1. Public HTTP Gateway Logs (`http-gateway/`)',
        '',
        f'Every outside HTTP request across all ten simulated AI API decoys, including headers and request bodies. Repeats beyond {MAX_PER_CLIENT_DAY} records per client, service and UTC day are omitted ({OMITTED_REPEATS:,} in this export); `telemetry.json` counts every request.',
        '',
        '| Service Log File | Decoy Service | Records | Size |',
        '|---|---|---:|---:|',
    ]
    for path, desc, cnt, sz in http_rows:
        readme.append(f'| [{path}]({path}) | {desc} | {cnt:,} | {fmt_size(sz)} |')

    readme += [
        '',
        '## 2. Pre-HTTP TCP & TLS Connection Spans (`otel-connections/`)',
        '',
        'OpenTelemetry `public.connection` spans recording TCP/TLS handshakes, SNI, and connections that closed before sending HTTP.',
        '',
        '| Log File | Coverage | Records | Size |',
        '|---|---|---:|---:|',
    ]
    for path, desc, cnt, sz in otel_rows:
        readme.append(f'| [{path}]({path}) | {desc} | {cnt:,} | {fmt_size(sz)} |')

    falco_days = [path.removeprefix('falco/falco-').removesuffix('.jsonl') for path, _, _, _ in falco_rows]
    falco_range = f' ({falco_days[0]} to {falco_days[-1]} UTC)' if falco_days else ''
    readme += [
        '',
        '## 3. Host Runtime Security Logs (`falco/`)',
        '',
        f'Falco host syscall and container runtime security alerts{falco_range}.',
        '',
        '| Log File | Coverage | Records | Size |',
        '|---|---|---:|---:|',
    ]
    for path, desc, cnt, sz in falco_rows:
        readme.append(f'| [{path}]({path}) | {desc} | {cnt:,} | {fmt_size(sz)} |')

    (args.out / 'README.md').write_text('\n'.join(readme) + '\n')
    total_http = sum(r[2] for r in http_rows)
    total_otel = sum(r[2] for r in otel_rows)
    total_falco = sum(r[2] for r in falco_rows)
    print(f'Exported {total_http:,} HTTP records (10 services), {total_otel:,} OTel connection spans, {total_falco:,} Falco events -> {args.out}')


if __name__ == '__main__':
    main()
