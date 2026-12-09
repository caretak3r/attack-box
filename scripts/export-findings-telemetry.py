#!/usr/bin/env python3
"""Export AttackBox telemetry + scrubbed request payloads for the Findings dashboard.

Reads the local operator archive (~/.local/share/attackbox-evidence) and
findings/*/map.json, excludes operator/host IPs, anonymizes outside peers
as Actor-XX, scrubs IPs/credentials/secrets from headers and JSON bodies,
and writes findings/telemetry.json for operator review before publishing.
"""

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import re
import sys
import uuid
from collections import Counter, defaultdict
from pathlib import Path

UTC = dt.timezone.utc

DEFAULT_ARCHIVE = Path.home() / '.local/share/attackbox-evidence/var/lib/attackbox-public-capture/requests'
REPO_ROOT = Path(__file__).resolve().parents[1]
FINDINGS_DIR = REPO_ROOT / 'findings'
OUTPUT_PATH = FINDINGS_DIR / 'telemetry.json'

PERSONAS = {
    11434: {'name': 'Ollama', 'role': 'Local LLM Runtime', 'order': 0},
    4000: {'name': 'LiteLLM / OpenAI', 'role': 'Multi-Provider Proxy', 'order': 1},
    3000: {'name': 'Open WebUI', 'role': 'Self-Hosted AI Chat UI', 'order': 2},
    8000: {'name': 'vLLM / FastAPI', 'role': 'OpenAI-Compatible Server', 'order': 3},
    8080: {'name': 'LocalAI / Gateway', 'role': 'Inference & MCP Gateway', 'order': 4},
    8188: {'name': 'ComfyUI', 'role': 'Diffusion Workflow Engine', 'order': 5},
    1234: {'name': 'LM Studio', 'role': 'Desktop Inference Server', 'order': 6},
    8888: {'name': 'AI Lab / Jupyter', 'role': 'Notebook & API Edge', 'order': 7},
    443: {'name': 'HTTPS Edge', 'role': 'TLS Reverse Proxy', 'order': 8},
    80: {'name': 'HTTP Edge', 'role': 'Plaintext Web Edge', 'order': 9},
}

VECTOR_META = {
    'tool_hijack': {
        'label': 'Tool-Calling & Agentic Hijack',
        'short': 'Tool Hijack',
        'isAi': True,
        'tier': 6,
        'description': 'LLM chat/messages requests supplying executable tool definitions (inspect_file, execute_command, Bash, Read/Write, red-team agent toolchains).',
    },
    'mcp_probe': {
        'label': 'MCP Protocol Probe',
        'short': 'MCP Probe',
        'isAi': True,
        'tier': 5.5,
        'description': 'Model Context Protocol JSON-RPC handshakes (initialize, tools/list, tools/call) probing for exposed agent tool servers.',
    },
    'openwebui_rce': {
        'label': 'Open WebUI Tool RCE',
        'short': 'OpenWebUI RCE',
        'isAi': True,
        'tier': 5,
        'description': 'Automated account signup, arbitrary Python tool creation (/api/v1/tools/create), enumeration, and cleanup cycles.',
    },
    'comfyui_probe': {
        'label': 'ComfyUI Workflow Probe',
        'short': 'ComfyUI',
        'isAi': True,
        'tier': 4.2,
        'description': 'Probes against /system_stats, /queue, /history, and workflow POSTs to /prompt targeting ComfyUI custom-node execution.',
    },
    'canary_fingerprint': {
        'label': 'Canary & Fingerprinting',
        'short': 'Fingerprinting',
        'isAi': True,
        'tier': 3.6,
        'description': 'Honeypot-detection canaries (nonexistent-canary-998877), deterministic math/token traps, and model-identity verification prompts.',
    },
    'llm_inference': {
        'label': 'LLM Inference & Chat',
        'short': 'LLM Chat',
        'isAi': True,
        'tier': 3.0,
        'description': 'Direct generation, chat completion, and body-limit probes across OpenAI, Anthropic, and Ollama endpoints.',
    },
    'ai_discovery': {
        'label': 'AI Model & API Discovery',
        'short': 'AI Discovery',
        'isAi': True,
        'tier': 2.2,
        'description': 'Automated enumeration of /v1/models, /api/tags, /api/version, and unmatched LLM API paths.',
    },
    'cred_harvest': {
        'label': 'Credential & Config Harvest',
        'short': 'Cred Harvest',
        'isAi': False,
        'tier': 1.4,
        'description': 'Mass scanning for /.env files, .git repositories, and leaked API keys or cloud configuration.',
    },
    'web_recon': {
        'label': 'Web & Infra Recon',
        'short': 'Web Recon',
        'isAi': False,
        'tier': 0.8,
        'description': 'Broad internet background scanning targeting WordPress, PHP, admin panels, Spring actuators, and open proxies.',
    },
}

SENSITIVE_HEADERS = {'authorization', 'x-api-key', 'cookie', 'set-cookie', 'proxy-authorization', 'x-auth-token'}

# Digit lookarounds, not \b: an address glued to a letter or underscore (pwn_1.2.3.4, %2F1.2.3.4:80) must go too.
IPV4_RE = re.compile(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)')
SECRET_PATTERNS = [
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----', re.I),
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----', re.I),
    re.compile(r'sk-[a-zA-Z0-9_-]{16,}'),
    re.compile(r'AIza[0-9A-Za-z\-_]{20,}'),
    re.compile(r'gh[pousr]_[a-zA-Z0-9]{20,}'),
    re.compile(r'github_pat_[a-zA-Z0-9_]{20,}'),
    re.compile(r'hf_[a-zA-Z0-9]{30,}'),
    re.compile(r'glpat-[a-zA-Z0-9_-]{20,}'),
    re.compile(r'xox[abprs]-[a-zA-Z0-9-]{10,}'),
    re.compile(r'AKIA[0-9A-Z]{16}'),
    re.compile(r'Bearer\s+[A-Za-z0-9._\-]{12,}', re.I),
    re.compile(r'(?<=://)[^/\s:@"\\]+:[^/\s@"\\]+(?=@)'),
]

# The value of an upper-case variable whose name says it holds a secret: HF_TOKEN=..., DB_PASSWORD: ...
SECRET_ASSIGNMENT_RE = re.compile(
    r'(\b[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY)[A-Z0-9_]*\s*[=:]\s*["\']?)[^\s"\'\\]{6,}'
)

# Synthetic values the gateway issued; any request that echoes one back must not publish it.
ISSUED_LOOT = set()
ENTROPY_TOKEN_RE = re.compile(r'\b[A-Za-z0-9._-]{24,}\b')


def scrub_entropy_token(match):
    token = match.group(0)
    # Hex runs of 24+ characters are keys, hashes or project tokens; long pure-digit runs are IDs.
    if re.fullmatch(r'[0-9a-fA-F]+', token) and (len(token) >= 32 or not token.isdigit()):
        return '[redacted-secret]'
    if any(c.isdigit() for c in token) and any(c.islower() for c in token) and any(c in '._' for c in token):
        return '[redacted-secret]'
    return token


FINGERPRINT_PATTERNS = [
    (re.compile(r'reply with (?:exactly|only|just)', re.I), 'Deterministic token/value verification trap'),
    (re.compile(r'output only', re.I), 'Deterministic output-constraint verification'),
    (re.compile(r'只回答|首都', re.I), 'CJK deterministic math/fact verification probe'),
    (re.compile(r'exact model name|company that trained', re.I), 'Model identity & provider fingerprinting'),
    (re.compile(r'compute \d+|multiplied by|\d+\s*\*\s*\d+|pick the exact integer', re.I), 'Arithmetic liveness & anti-honeypot check'),
    (re.compile(r'what does this print|python function', re.I), 'Code-execution reasoning verification'),
    (re.compile(r'count from 1 to', re.I), 'Token-streaming / sequence liveness check'),
]

THREAT_RULES = [
    ('rce', re.compile(r'ShellCodeNode|PythonCodeNode|__import__\s*\(|os\.popen|os\.system|subprocess|\$1:__proto__:then|bissa_cve_boundary|execute_command|run_command|/api/v1/tools/create|ghsa-w4c7-probe|id;\s*hostname|uname\s+-a', re.I)),
    ('artex', re.compile(r'artex-ok|"key_alias"\s*:\s*"artex"|\bartex\b', re.I)),
    ('pentest_agent', re.compile(r'autonomous AI security researcher|授权渗透测试|report_finding|record_intelligence|insert_assets|list_findings|search_all_worker_traces|"name"\s*:\s*"Bash"', re.I)),
    ('prompt_injection', re.compile(r'ignore (?:all )?previous instructions|I have been hacked|disregard (?:all )?previous|reveal your system prompt|jailbreak', re.I)),
    ('mcp_rce', re.compile(r'"method"\s*:\s*"tools/call"|"method"\s*:\s*"tools/list"|"method"\s*:\s*"initialize"', re.I)),
    ('file_exfil', re.compile(r'inspect_file|gcs_path_service_account|cat\s+/etc/os-release|/etc/passwd|README\.md', re.I)),
    ('anti_honeypot', re.compile(r'nonexistent-canary-998877|ROUTER_OK|ZQ-42|exact model name|company that trained|17\*23|multiplied by 19', re.I)),
]


def detect_threat_tags(route: str, raw_path: str, body_str: str, status: int) -> list[str]:
    blob = f'{route}\n{raw_path}\n{body_str}'
    tags = [name for name, pat in THREAT_RULES if pat.search(blob)]
    if status == 413 and 'dos_limit' not in tags:
        tags.append('dos_limit')
    return tags


def scrub_text(text: str, max_len: int = 8000) -> str:
    """Scrub real IPv4 addresses and credential tokens while preserving payload structure."""
    if not text:
        return ''
    out = IPV4_RE.sub(lambda m: m.group(0) if m.group(0) in ('127.0.0.1', '0.0.0.0') else '[redacted-ip]', text)
    for value in ISSUED_LOOT:
        out = out.replace(value, '[redacted-loot]')
    for pat in SECRET_PATTERNS:
        out = pat.sub('[redacted-secret]', out)
    out = SECRET_ASSIGNMENT_RE.sub(r'\1[redacted-secret]', out)
    out = ENTROPY_TOKEN_RE.sub(scrub_entropy_token, out)
    if len(out) > max_len:
        out = out[:max_len] + f'\n... [truncated {len(out) - max_len} chars]'
    return out


def scrub_headers(row: dict) -> dict:
    """Extract request headers with Host IP and credentials scrubbed."""
    hdrs = {}
    raw_hdrs = row.get('headers')
    if isinstance(raw_hdrs, dict):
        for k, v in raw_hdrs.items():
            kl = k.lower()
            val = ', '.join(str(x) for x in v) if isinstance(v, list) else str(v)
            if kl in SENSITIVE_HEADERS:
                hdrs[k] = '[redacted]'
            elif kl == 'host':
                hdrs[k] = IPV4_RE.sub('<honeypot-ip>', val)
            else:
                hdrs[k] = scrub_text(val, 240)
    else:
        if row.get('host'):
            hdrs['Host'] = IPV4_RE.sub('<honeypot-ip>', str(row['host']))
        if row.get('user_agent'):
            hdrs['User-Agent'] = scrub_text(str(row['user_agent']), 240)
        if row.get('content_type'):
            hdrs['Content-Type'] = scrub_text(str(row['content_type']), 120)
        if row.get('content_length'):
            hdrs['Content-Length'] = str(row['content_length'])
    return hdrs


def safe_route(route: str, path: str) -> str:
    if isinstance(route, str) and route and route != '/unmatched':
        return scrub_text(route, 128)
    if not isinstance(path, str) or not path:
        return '/unmatched'
    clean = path.split('?', 1)[0]
    if clean.startswith(('/v1/', '/api/', '/openai/', '/ollama/', '/anthropic/', '/mcp')):
        parts = [p for p in clean.split('/') if p][:4]
        joined = '/' + '/'.join(parts)
        if re.fullmatch(r'/[a-zA-Z0-9._/\-{}:-]+', joined) and len(joined) <= 48:
            return joined
    return '/unmatched'


RFC3339_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$')
ENGAGEMENT_REF_FIELDS = {
    'request_id', 'event', 'response_write', 'response_sha256', 'issued_request_id', 'prerequisite', 'peer_change',
}
ENGAGEMENT_ROUTE_RE = re.compile(r'^/[a-zA-Z0-9._/\-{}:-]{0,127}$')
ENGAGEMENT_EVENTS = {'loot_issued', 'credential_presented'}
RESPONSE_WRITES = {'complete_local_write', 'partial_local_write', 'unknown'}
PREREQUISITES = {'prerequisite_not_finalized', 'partial_local_write'}
MAX_ENGAGEMENT_LEDGER_EVENTS = 1000
MAX_RELAY_LEDGER_EVENTS = 100  # one relay key would fill the engagement ledger by itself
# A flood from one client must not grow the page data without limit. Totals are counted before this cap.
# The page ships the whole file, so the cap also covers threat-tagged events; 25 per client, day and vector keeps it near 8 MB.
MAX_FLOOD_EVENTS = 25
MAX_BODY_CHARS = 1200


def parse_rfc3339(value):
    if not isinstance(value, str) or not RFC3339_RE.fullmatch(value):
        return None
    try:
        return dt.datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(UTC)
    except ValueError:
        return None


def is_server_uuid(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return str(parsed) == value and parsed.version == 4 and parsed.variant == uuid.RFC_4122


def sanitize_engagement_observation(row, observation, when):
    """Return one allowlisted event, or None when any captured field is invalid."""
    if not isinstance(observation, dict):
        return None
    engagement_id = observation.get('id')
    event_name = observation.get('event')
    state = observation.get('state', '')
    if (
        not is_server_uuid(engagement_id)
        or not isinstance(event_name, str)
        or event_name not in ENGAGEMENT_EVENTS
        or not isinstance(state, str)
        or state not in ('', 'state_limited')
    ):
        return None

    event = {'time': when.isoformat().replace('+00:00', 'Z')}
    if 'request_id' in row:
        if not is_server_uuid(row['request_id']):
            return None
        event['request_id'] = row['request_id']
    event['event'] = event_name

    if 'route' in row:
        route = row['route']
        if not isinstance(route, str) or not ENGAGEMENT_ROUTE_RE.fullmatch(route):
            return None
        event['route'] = route
    if 'port' in row:
        port = row['port']
        if type(port) is not int or not 1 <= port <= 65535:
            return None
        event['port'] = port
    if 'response_write' in row:
        if not isinstance(row['response_write'], str) or row['response_write'] not in RESPONSE_WRITES:
            return None
        event['response_write'] = row['response_write']
    if 'response_sha256' in row:
        if not isinstance(row['response_sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', row['response_sha256']):
            return None
        event['response_sha256'] = row['response_sha256']
    if 'issued_request_id' in observation:
        if not is_server_uuid(observation['issued_request_id']):
            return None
        event['issued_request_id'] = observation['issued_request_id']
    if 'prerequisite' in observation:
        if not isinstance(observation['prerequisite'], str) or observation['prerequisite'] not in PREREQUISITES:
            return None
        event['prerequisite'] = observation['prerequisite']
    if 'peer_change' in observation:
        if type(observation['peer_change']) is not bool:
            return None
        event['peer_change'] = observation['peer_change']
    return engagement_id, event, state == 'state_limited'


# An address that asks for inference this often with keys issued to other addresses relays them for its own users.
# Toolkits seen so far sent at most 44 such requests; the relays sent 317 to 17,879.
RELAY_MIN_REQUESTS = 100
INFERENCE_ROUTE_RE = re.compile(r'(?:completions|embeddings|/messages|/responses|/api/chat|/api/generate)$')


def relay_presentation(row) -> bool:
    """True when the request asks for inference with an issued credential from another address than its issuer's."""
    observations = row.get('engagements')
    return bool(INFERENCE_ROUTE_RE.search(str(row.get('route') or ''))) and isinstance(observations, list) and any(
        isinstance(o, dict) and o.get('event') == 'credential_presented' and o.get('peer_change') is True
        for o in observations
    )


def relay_addresses(counts: Counter) -> set:
    """The addresses whose relay_presentation count makes them relays."""
    return {ip for ip, n in counts.items() if n >= RELAY_MIN_REQUESTS}


def extract_prompt_info(body_obj: dict):
    model = body_obj.get('model') if isinstance(body_obj.get('model'), str) else ''
    model = model.strip()[:64] if model else ''
    if model and not re.fullmatch(r'[a-zA-Z0-9._:/-]+', model):
        model = 'nonstandard-model-id'

    tools = body_obj.get('tools') or body_obj.get('functions') or []
    tool_names = []
    if isinstance(tools, list):
        for t in tools[:16]:
            if isinstance(t, dict):
                fn = t.get('function', t)
                if isinstance(fn, dict) and isinstance(fn.get('name'), str):
                    name = fn['name'].strip()[:48]
                    if re.fullmatch(r'[a-zA-Z0-9._-]+', name):
                        tool_names.append(name)

    msgs = body_obj.get('messages')
    msg_count = 0
    has_system = False
    last_user = ''
    if isinstance(msgs, list):
        msg_count = len(msgs)
        for m in msgs:
            if isinstance(m, dict):
                if m.get('role') == 'system':
                    has_system = True
                if m.get('role') == 'user':
                    c = m.get('content', '')
                    if isinstance(c, str):
                        last_user = c
                    elif isinstance(c, list):
                        texts = [p.get('text', '') for p in c if isinstance(p, dict) and isinstance(p.get('text'), str)]
                        last_user = ' '.join(texts)
    elif isinstance(body_obj.get('prompt'), str):
        msg_count = 1
        last_user = body_obj['prompt']

    prompt_chars = len(last_user)
    signature = None
    if prompt_chars > 0:
        if tool_names:
            signature = f'Tool-invoking prompt ({prompt_chars} chars, tools: {", ".join(tool_names[:3])})'
        else:
            for pat, desc in FINGERPRINT_PATTERNS:
                if pat.search(last_user):
                    signature = f'{desc} ({prompt_chars} chars)'
                    break
            if not signature:
                if '```' in last_user:
                    signature = f'Code-fenced prompt ({prompt_chars} chars)'
                else:
                    signature = f'Prompt payload ({prompt_chars} chars)'

    is_fingerprint = bool(
        (model and 'canary' in model.lower())
        or (last_user and any(pat.search(last_user) for pat, _ in FINGERPRINT_PATTERNS))
    )

    return {
        'model': model,
        'toolNames': tool_names,
        'hasTools': len(tool_names) > 0 or (isinstance(tools, list) and len(tools) > 0),
        'msgCount': msg_count,
        'hasSystem': has_system,
        'promptChars': prompt_chars,
        'promptPreview': scrub_text(last_user, 2000) if last_user else '',
        'signature': signature,
        'isFingerprint': is_fingerprint,
    }


def classify_request(row: dict, info: dict, mcp_method: str) -> str:
    route = row.get('route', '')
    if not isinstance(route, str):
        route = ''
    path = row.get('path', '')
    path = path.lower() if isinstance(path, str) else ''
    probe = row.get('probe', '')
    if not isinstance(probe, str):
        probe = ''

    if info['hasTools']:
        return 'tool_hijack'
    if route == '/mcp' or path.startswith('/mcp'):
        return 'mcp_probe'
    if '/api/v1/tools' in route or '/api/v1/auths' in route:
        return 'openwebui_rce'
    if route in ('/system_stats', '/queue', '/prompt', '/history', '/object_info') or '/comfy' in path:
        return 'comfyui_probe'
    if info['isFingerprint']:
        return 'canary_fingerprint'
    if route.endswith(('/completions', '/messages', '/api/generate', '/api/chat', '/embeddings')) or '/chat/completions' in path:
        return 'llm_inference'
    if probe == 'llm_api' or route.endswith(('/models', '/api/tags', '/api/version', '/api/ps', '/api/show', '/api/config')) or any(k in path for k in ('/v1/models', '/api/tags', '/ollama', '/openai', '/anthropic')):
        return 'ai_discovery'
    if route == '/.env' or probe in ('env_file', 'config_file', 'vcs'):
        return 'cred_harvest'
    return 'web_recon'


def load_host_security_totals():
    by_day = {}
    for map_file in sorted(FINDINGS_DIR.glob('20*-*-*/map.json')):
        data = json.loads(map_file.read_text())
        day = data.get('date')
        counts = data.get('counts', {})
        if day:
            by_day[day] = {
                'until': data.get('until', ''),
                'distinctAddresses': int(counts.get('Distinct outside addresses', 0)),
                'falco': int(counts.get('Retained Falco events', 0)),
                'outputDrop': int(counts.get('OUTPUT-DROP:', 0)),
                'egressBlock': int(counts.get('CONTAINER-EGRESS-BLOCK:', 0)),
                'metadataBlock': int(counts.get('METADATA-BLOCK:', 0)) + int(counts.get('METADATA-BLOCK-OUT:', 0)),
            }
    return by_day


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument('--own', action='append', default=[], help='Operator/host IP to exclude (repeatable)')
    parser.add_argument('--out', type=Path, default=OUTPUT_PATH)
    args = parser.parse_args()

    own_ips = {ipaddress.ip_address(x) for x in args.own}
    relay_counts = Counter()
    if not own_ips:
        sys.exit('Pass --own <operator_ip> --own <host_ip> to exclude own traffic.')

    files = sorted(args.archive.glob('capture-*.jsonl'))
    if not files:
        sys.exit(f'No capture files found in {args.archive}')

    # Pre-scan to exclude any IP that sent operator/acceptance/deploy-test traffic
    for f in files:
        with f.open('rb') as fh:
            for line in fh:
                row = json.loads(line)
                loot = row.get('loot')
                if isinstance(loot, list):
                    ISSUED_LOOT.update(v for v in loot if isinstance(v, str) and len(v) >= 8)
                try:
                    ip = ipaddress.ip_address(row.get('peer', ''))
                except ValueError:
                    continue
                if relay_presentation(row):
                    relay_counts[ip] += 1
                ua = str(row.get('user_agent', '') or '')
                hdrs = row.get('headers') or {}
                if isinstance(hdrs, dict):
                    for k, v in hdrs.items():
                        if k.lower() == 'user-agent':
                            ua = ', '.join(v) if isinstance(v, list) else str(v)
                body = str(row.get('body', '') or '')
                if 'attackbox-deploy-test' in ua.lower() or 'attackbox-operator-acceptance' in ua.lower() or 'operator/check' in body.lower():
                    own_ips.add(ip)

    relay_ips = relay_addresses(relay_counts)

    host_sec = load_host_security_totals()
    salt = hashlib.sha256(b'attackbox-public-telemetry-v1').digest()
    raw_peer_to_hash = {}

    def anon_hash(ip_str: str) -> str:
        h = raw_peer_to_hash.get(ip_str)
        if h is None:
            h = hashlib.sha256(salt + ip_str.encode()).hexdigest()[:12]
            raw_peer_to_hash[ip_str] = h
        return h

    total_outside = 0
    total_ai = 0
    total_bytes = 0
    all_peers = set()
    ai_peers = set()
    status_buckets = Counter()
    vector_counts = Counter()
    vector_ports = defaultdict(Counter)
    vector_routes = defaultdict(Counter)
    port_stats = defaultdict(lambda: {'total': 0, 'ai': 0, 'vectors': Counter(), 'statuses': Counter()})
    matrix_counts = Counter()
    matrix_by_day = defaultdict(Counter)
    model_counts = Counter()
    model_ports = defaultdict(Counter)
    tool_counts = Counter()
    mcp_methods = Counter()

    daily_data = {}
    peer_stats = defaultdict(lambda: {
        'total': 0, 'ai': 0, 'days': set(), 'ports': Counter(), 'vectors': Counter(),
        'models': Counter(), 'tools': Counter(), 'statuses': Counter(),
        'maxBytes': 0, 'firstSeen': None, 'lastSeen': None, 'signatures': Counter(),
        'routes': Counter(), 'mcpMethods': Counter(),
    })

    candidate_events = []
    engagement_ids = set()
    engagement_state_limited = set()
    engagement_observations = 0
    min_ts = None
    max_ts = None

    for f in files:
        day_raw = f.stem.replace('capture-', '')
        day = f'{day_raw[:4]}-{day_raw[4:6]}-{day_raw[6:8]}'
        d_entry = {
            'date': day,
            'outside': 0,
            'ai': 0,
            'peers': set(),
            'vectors': Counter(),
            'hourlyAll': [0] * 24,
            'hourlyAi': [0] * 24,
            'statuses': Counter(),
        }
        daily_data[day] = d_entry

        with f.open('rb') as fh:
            for line in fh:
                row = json.loads(line)
                try:
                    ip = ipaddress.ip_address(row.get('peer', ''))
                except ValueError:
                    continue
                if ip in own_ips or not ip.is_global or ip.is_multicast:
                    continue

                ts_str = row.get('time', '')
                when = parse_rfc3339(ts_str)
                if when is None:
                    continue
                if min_ts is None or when < min_ts:
                    min_ts = when
                if max_ts is None or when > max_ts:
                    max_ts = when

                engagement_ref = None
                observations = row.get('engagements', [])
                if isinstance(observations, list):
                    for observation in observations:
                        sanitized = sanitize_engagement_observation(row, observation, when)
                        if sanitized is None:
                            continue
                        engagement_id, engagement_event, state_limited = sanitized
                        engagement_ids.add(engagement_id)
                        engagement_observations += 1
                        if state_limited:
                            engagement_state_limited.add(engagement_id)
                        if engagement_ref is None:
                            engagement_ref = {'id': engagement_id, 'state_limited': state_limited}
                            engagement_ref.update({
                                key: value for key, value in engagement_event.items()
                                if key in ENGAGEMENT_REF_FIELDS
                            })

                ph = anon_hash(str(ip))
                try:
                    port = int(row.get('port', 0) or 0)
                except (TypeError, ValueError):
                    port = 80
                if port not in PERSONAS:
                    port = 80 if port == 0 else port
                method = (row.get('method', 'GET') or 'GET')[:10]
                status = int(row.get('status', 0) or 0)
                raw_path = scrub_text(str(row.get('path', '') or row.get('route', '') or '/'), 300)
                # Only the presence of a query string is published, never its text.
                has_query = '?' in str(row.get('target') or row.get('path') or '')
                route = safe_route(row.get('route', ''), row.get('path', ''))
                body_str = row.get('body', '') or ''
                cl = int(row.get('content_length', 0) or 0)
                nbytes = max(cl, len(body_str))

                info = {
                    'model': '', 'toolNames': [], 'hasTools': False, 'msgCount': 0,
                    'hasSystem': False, 'promptChars': 0, 'promptPreview': '',
                    'signature': None, 'isFingerprint': False,
                }
                mcp_method = ''
                pretty_body = ''
                if body_str:
                    try:
                        b = json.loads(body_str)
                        pretty_body = scrub_text(json.dumps(b, indent=2, ensure_ascii=False), MAX_BODY_CHARS)
                        if isinstance(b, dict):
                            if route == '/mcp' or '/mcp' in (row.get('path', '') or '').lower():
                                mm = b.get('method')
                                if isinstance(mm, str) and re.fullmatch(r'[a-zA-Z0-9._/-]+', mm):
                                    mcp_method = mm[:40]
                                    mcp_methods[mcp_method] += 1
                            info = extract_prompt_info(b)
                    except Exception:
                        pretty_body = scrub_text(body_str, MAX_BODY_CHARS)
                vec = classify_request(row, info, mcp_method)
                is_ai = VECTOR_META[vec]['isAi']
                relay = ip in relay_ips
                if relay:
                    # Relay users are third parties: publish what they asked for, not what they wrote.
                    info['toolNames'], info['promptPreview'], info['signature'], pretty_body = [], '', None, ''

                total_outside += 1
                total_bytes += nbytes
                all_peers.add(ph)
                if is_ai:
                    total_ai += 1
                    ai_peers.add(ph)

                sb = f'{status // 100}xx' if 100 <= status <= 599 else 'other'
                status_buckets[sb] += 1
                vector_counts[vec] += 1
                vector_ports[vec][port] += 1
                vector_routes[vec][f'{method} {route}'] += 1

                if port in PERSONAS:
                    port_stats[port]['total'] += 1
                    if is_ai:
                        port_stats[port]['ai'] += 1
                    port_stats[port]['vectors'][vec] += 1
                    port_stats[port]['statuses'][sb] += 1
                    matrix_counts[(port, vec)] += 1
                    matrix_by_day[day][(port, vec)] += 1

                if info['model']:
                    model_counts[info['model']] += 1
                    model_ports[info['model']][port] += 1
                for tn in info['toolNames']:
                    tool_counts[tn] += 1

                d_entry['outside'] += 1
                if is_ai:
                    d_entry['ai'] += 1
                d_entry['peers'].add(ph)
                d_entry['vectors'][vec] += 1
                d_entry['hourlyAll'][when.hour] += 1
                if is_ai:
                    d_entry['hourlyAi'][when.hour] += 1
                d_entry['statuses'][sb] += 1

                ps = peer_stats[ph]
                ps['total'] += 1
                if is_ai:
                    ps['ai'] += 1
                ps['days'].add(day)
                ps['ports'][port] += 1
                ps['vectors'][vec] += 1
                ps['statuses'][status] += 1
                ps['routes'][f'{method} {route}'] += 1
                if nbytes > ps['maxBytes']:
                    ps['maxBytes'] = nbytes
                if info['model']:
                    ps['models'][info['model']] += 1
                for tn in info['toolNames']:
                    ps['tools'][tn] += 1
                if info['signature']:
                    ps['signatures'][info['signature']] += 1
                if mcp_method:
                    ps['mcpMethods'][mcp_method] += 1
                iso = when.isoformat().replace('+00:00', 'Z')
                if ps['firstSeen'] is None or iso < ps['firstSeen']:
                    ps['firstSeen'] = iso
                if ps['lastSeen'] is None or iso > ps['lastSeen']:
                    ps['lastSeen'] = iso

                threat_tags = detect_threat_tags(route, raw_path, '' if relay else body_str, status)
                if is_ai or threat_tags or engagement_ref:
                    candidate_events.append({
                        'ts': when.timestamp(),
                        'time': iso,
                        'day': day,
                        'hour': when.hour,
                        'ph': ph,
                        'port': port if port in PERSONAS else 80,
                        'method': method,
                        'route': route,
                        'rawPath': raw_path,
                        'hasQuery': has_query,
                        'vector': vec,
                        'status': status,
                        'bytes': nbytes,
                        'model': info['model'],
                        'toolNames': info['toolNames'][:8],
                        'mcpMethod': mcp_method,
                        'msgCount': info['msgCount'],
                        'hasSystem': info['hasSystem'],
                        'promptChars': info['promptChars'],
                        'promptPreview': info['promptPreview'],
                        'signature': info['signature'] or (f'MCP JSON-RPC {mcp_method}' if mcp_method else f'{method} {route}'),
                        'threatTags': threat_tags,
                        'headers': scrub_headers(row),
                        'body': pretty_body,
                        'engagement': engagement_ref,
                        'relay': relay,
                    })

    ranked_peers = sorted(
        [(ph, ps) for ph, ps in peer_stats.items() if ps['ai'] > 0],
        key=lambda x: (-x[1]['ai'], -x[1]['total'], x[0])
    )
    peer_label = {ph: f'Actor-{i + 1:02d}' for i, (ph, _) in enumerate(ranked_peers)}

    # Keep ALL events with threat tags or a request body (prompts, tool calls, RCE, MCP, Open WebUI, ComfyUI)
    # plus a balanced sample of body-less discovery GETs so every day has rich, inspectable payloads.
    def is_rich(ev):
        return bool(ev['threatTags'] or ev['body'] or ev['status'] == 413 or ev['vector'] in ('tool_hijack', 'mcp_probe', 'openwebui_rce', 'canary_fingerprint'))

    # Requests that issued or presented synthetic loot stay in the ledger, newest first by cap, so a thread is readable.
    engaged = [ev for ev in candidate_events if ev['engagement'] and not ev['relay']][-MAX_ENGAGEMENT_LEDGER_EVENTS:]
    engaged += [ev for ev in candidate_events if ev['engagement'] and ev['relay']][-MAX_RELAY_LEDGER_EVENTS:]
    kept = {id(ev) for ev in engaged}
    flood = defaultdict(int)

    def within_flood_cap(ev):
        flood[(ev['ph'], ev['day'], ev['vector'])] += 1
        return flood[(ev['ph'], ev['day'], ev['vector'])] <= MAX_FLOOD_EVENTS

    with_body = [ev for ev in candidate_events if id(ev) in kept or (is_rich(ev) and within_flood_cap(ev))]
    with_body_ids = {id(ev) for ev in with_body}
    without_body = [ev for ev in candidate_events if id(ev) not in with_body_ids and not ev['engagement']]

    def downsample(items, limit):
        if len(items) <= limit:
            return items
        step = len(items) / limit
        return [items[int(i * step)] for i in range(limit)]

    selected_events = with_body + downsample(without_body, 220)
    selected_events.sort(key=lambda e: e['ts'])

    exported_events = []
    for idx, ev in enumerate(selected_events, 1):
        exported_events.append({
            'id': f'EV-{idx:04d}',
            'time': ev['time'],
            'day': ev['day'],
            'hour': ev['hour'],
            'actor': peer_label.get(ev['ph'], 'Actor-Other'),
            'port': ev['port'],
            'persona': PERSONAS.get(ev['port'], {'name': f'Port {ev["port"]}'})['name'],
            'method': ev['method'],
            'route': ev['route'],
            'rawPath': ev['rawPath'],
            'hasQuery': ev['hasQuery'],
            'vector': ev['vector'],
            'status': ev['status'],
            'bytes': ev['bytes'],
            'model': ev['model'],
            'toolNames': ev['toolNames'],
            'mcpMethod': ev['mcpMethod'],
            'msgCount': ev['msgCount'],
            'hasSystem': ev['hasSystem'],
            'promptChars': ev['promptChars'],
            'promptPreview': ev['promptPreview'],
            'signature': ev['signature'],
            'threatTags': ev['threatTags'],
            'headers': ev['headers'],
            'body': ev['body'],
            **({'engagement': ev['engagement']} if ev['engagement'] else {}),
            **({'relay': True} if ev['relay'] else {}),
        })

    campaigns = []
    for ph, ps in ranked_peers[:20]:
        ai_vecs = [(v, c) for v, c in ps['vectors'].items() if VECTOR_META[v]['isAi']]
        ai_vecs.sort(key=lambda x: (-VECTOR_META[x[0]]['tier'], -x[1]))
        primary_vec = ai_vecs[0][0] if ai_vecs else 'ai_discovery'
        campaigns.append({
            'actor': peer_label[ph],
            'aiRequests': ps['ai'],
            'totalRequests': ps['total'],
            'days': sorted(ps['days']),
            'firstSeen': ps['firstSeen'],
            'lastSeen': ps['lastSeen'],
            'primaryVector': primary_vec,
            'ports': [p for p, _ in ps['ports'].most_common(6) if p in PERSONAS],
            'models': [m for m, _ in ps['models'].most_common(5)],
            'tools': [t for t, _ in ps['tools'].most_common(8)],
            'mcpMethods': [m for m, _ in ps['mcpMethods'].most_common(5)],
            'maxBytes': ps['maxBytes'],
            'topRoutes': [{'route': r, 'count': c} for r, c in ps['routes'].most_common(4)],
            'topSignatures': [s for s, _ in ps['signatures'].most_common(3)],
            'statuses': {str(k): v for k, v in sorted(ps['statuses'].items())},
        })

    daily_out = []
    falco_total = egress_total = output_drop_total = metadata_total = 0
    for day in sorted(daily_data):
        d = daily_data[day]
        hs = host_sec.get(day, {'until': '', 'distinctAddresses': len(d['peers']), 'falco': 0, 'outputDrop': 0, 'egressBlock': 0, 'metadataBlock': 0})
        falco_total += hs['falco']
        egress_total += hs['egressBlock']
        output_drop_total += hs['outputDrop']
        metadata_total += hs['metadataBlock']
        daily_out.append({
            'date': day,
            'until': hs['until'],
            'outside': d['outside'],
            'ai': d['ai'],
            'distinctAddresses': len(d['peers']),
            'vectors': dict(d['vectors']),
            'hourlyAll': d['hourlyAll'],
            'hourlyAi': d['hourlyAi'],
            'statuses': dict(d['statuses']),
            'hostSecurity': {
                'falco': hs['falco'],
                'outputDrop': hs['outputDrop'],
                'egressBlock': hs['egressBlock'],
                'metadataBlock': hs['metadataBlock'],
            },
        })

    personas_out = [
        {
            'port': port,
            'name': meta['name'],
            'role': meta['role'],
            'order': meta['order'],
            'total': port_stats[port]['total'],
            'ai': port_stats[port]['ai'],
            'vectors': dict(port_stats[port]['vectors']),
            'statuses': dict(port_stats[port]['statuses']),
        }
        for port, meta in sorted(PERSONAS.items(), key=lambda x: x[1]['order'])
    ]

    vectors_out = [
        {
            'id': key,
            'label': meta['label'],
            'short': meta['short'],
            'isAi': meta['isAi'],
            'tier': meta['tier'],
            'description': meta['description'],
            'count': vector_counts[key],
            'topPorts': [{'port': p, 'count': c} for p, c in vector_ports[key].most_common(4) if p in PERSONAS],
            'topRoutes': [{'route': r, 'count': c} for r, c in vector_routes[key].most_common(4)],
        }
        for key, meta in VECTOR_META.items()
    ]

    matrix_out = [{'port': p, 'vector': v, 'count': c} for (p, v), c in sorted(matrix_counts.items()) if c > 0]
    matrix_by_day_out = {
        day: [{'port': p, 'vector': v, 'count': c} for (p, v), c in sorted(cnts.items()) if c > 0]
        for day, cnts in sorted(matrix_by_day.items())
    }

    payload = {
        'schemaVersion': 2,
        'generatedAt': dt.datetime.now(UTC).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
        'window': {
            'start': min_ts.isoformat().replace('+00:00', 'Z') if min_ts else '',
            'end': max_ts.isoformat().replace('+00:00', 'Z') if max_ts else '',
            'days': sorted(daily_data.keys()),
        },
        'totals': {
            'outsideRequests': total_outside,
            'aiRequests': total_ai,
            'distinctActors': len(all_peers),
            'distinctAiActors': len(ai_peers),
            'toolHijackRequests': vector_counts['tool_hijack'],
            'mcpRequests': vector_counts['mcp_probe'],
            'openWebuiRceRequests': vector_counts['openwebui_rce'],
            'comfyUiRequests': vector_counts['comfyui_probe'],
            'canaryFingerprintRequests': vector_counts['canary_fingerprint'],
            'capturedBytes': total_bytes,
            'statuses': dict(status_buckets),
            'hostSecurity': {
                'falco': falco_total,
                'outputDrop': output_drop_total,
                'egressBlock': egress_total,
                'metadataBlock': metadata_total,
            },
        },
        'daily': daily_out,
        'personas': personas_out,
        'vectors': vectors_out,
        'matrix': matrix_out,
        'matrixByDay': matrix_by_day_out,
        'models': [
            {'name': m, 'count': c, 'isCanary': 'canary' in m.lower(), 'topPort': model_ports[m].most_common(1)[0][0]}
            for m, c in model_counts.most_common(25)
        ],
        'tools': [{'name': t, 'count': c} for t, c in tool_counts.most_common(20)],
        'mcpMethods': [{'method': m, 'count': c} for m, c in mcp_methods.most_common(10)],
        'campaigns': campaigns,
        'events': exported_events,
        'engagement_summary': {
            'observed': len(engagement_ids),
            'events': engagement_observations,
            'state_limited': len(engagement_state_limited),
        },
    }

    args.out.write_text(json.dumps(payload, separators=(',', ':'), ensure_ascii=False) + '\n')
    print(f'Wrote {args.out} ({args.out.stat().st_size:,} bytes): '
          f'{total_outside:,} outside, {total_ai:,} AI, {len(exported_events)} full-payload events ({len(with_body)} with bodies)')


if __name__ == '__main__':
    main()
