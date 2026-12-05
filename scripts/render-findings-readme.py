#!/usr/bin/env python3
"""Rewrite the generated blocks of findings/README.md from findings/telemetry.json.

Each block sits between `<!-- generated:NAME -->` and `<!-- /generated:NAME -->`.
Prose outside the markers stays as written.
"""
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FINDINGS = ROOT / 'findings'

VECTOR_TEXT = {
    'tool_hijack': ('Tool-Calling & Agentic Hijack', 'Requests supplying executable tool schemas (`inspect_file`, `execute_command`, `get_weather`, plus autonomous coding/red-team toolchains `Bash`, `Read`, `Write`, `Edit`, `Skill`, `report_finding`, `record_intelligence`).'),
    'mcp_probe': ('MCP Protocol Probe', 'JSON-RPC handshakes against `/mcp`: `initialize`, `tools/list`, `notifications/initialized`, and `tools/call`.'),
    'openwebui_rce': ('Open WebUI Tool RCE', 'Automated cycles of account signup, tool creation, tool listing, and tool deletion.'),
    'comfyui_probe': ('ComfyUI Workflow Probe', 'Enumeration of `/system_stats`, `/history`, and `/queue`, and workflow injection POSTs to `/prompt`.'),
    'canary_fingerprint': ('Canary & Fingerprinting', 'Anti-honeypot canary models (`nonexistent-canary-998877`), deterministic math/token traps, CJK liveness checks, and model-identity prompts. Includes the Dec 3 arithmetic-canary prober ([dossier](actors/canary-prober.md)).'),
    'llm_inference': ('LLM Inference & Chat', 'Direct chat completions, multi-turn conversation histories, and 64 KiB body-limit probing across OpenAI, Anthropic, and Ollama routes.'),
    'ai_discovery': ('AI Model & API Discovery', 'Automated sweeps of `/v1/models`, `/api/tags`, `/api/version`, and unmatched LLM API paths.'),
    'cred_harvest': ('Credential & Config Harvest', 'Background scanning for `/.env`, config files, and `.git` repositories.'),
    'web_recon': ('Web & Infra Recon', 'Internet background scanning for WordPress, PHP, admin panels, Spring actuators, and open proxies.'),
}


def n(value):
    return f'{value:,}'


def short_date(day):
    d = datetime.strptime(day, '%Y-%m-%d')
    return f'{d:%b} {d.day}'


def totals_block(t):
    tot, days = t['totals'], t['daily']
    hs = tot['hostSecurity']
    falco_days = [d['date'] for d in days if d['hostSecurity']['falco']]
    falco_label = 'Retained Falco runtime events'
    if falco_days and falco_days[-1] != days[-1]['date']:
        falco_label += f' (none after {short_date(falco_days[-1])})'
    ai_vectors = sum(1 for v in t['vectors'] if v['isAi'])
    gen = t['generatedAt']
    rows = [
        ('Outside HTTP requests', tot['outsideRequests']),
        (f'AI-targeted requests (across {ai_vectors} AI attack vectors)', tot['aiRequests']),
        ('Distinct anonymized outside actors', tot['distinctActors']),
        ('Distinct AI-probing actors', tot['distinctAiActors']),
        ('Tool-calling & agentic hijack requests', tot['toolHijackRequests']),
        ('MCP (Model Context Protocol) JSON-RPC probes', tot['mcpRequests']),
        ('Open WebUI arbitrary tool RCE probes', tot['openWebuiRceRequests']),
        ('ComfyUI workflow & engine probes', tot['comfyUiRequests']),
        ('Canary & deterministic fingerprinting probes', tot['canaryFingerprintRequests']),
        ('Host container egress blocks (`CONTAINER-EGRESS-BLOCK`)', hs['egressBlock']),
        (falco_label, hs['falco']),
    ]
    first, last = days[0]['date'], days[-1]['date']
    out = [
        f'## Snapshot Totals ({short_date(first)} – {short_date(last)}, {last[:4]} UTC)',
        '',
        f'Counts come from [`telemetry.json`](telemetry.json), generated {gen[:10]} {gen[11:16]} UTC. {short_date(last)} is a partial day.',
        '',
        '| Metric | Observed Count |',
        '|---|---:|',
    ]
    out += [f'| {label} | {n(v)} |' for label, v in rows]
    return '\n'.join(out)


def vectors_block(t):
    out = ['| Attack Vector | Requests | Primary Targets & Observed Behavior |', '|---|---:|---|']
    by_id = {v['id']: v for v in t['vectors']}
    order = sorted((k for k in VECTOR_TEXT if k in by_id), key=lambda k: -by_id[k]['tier'])
    for vid in order:
        v = by_id.get(vid)
        if v is None:
            continue
        label, text = VECTOR_TEXT[vid]
        routes = ', '.join(f'`{r["route"]}` ({n(r["count"])})' for r in v.get('topRoutes', []))
        if routes:
            text += f' Top routes: {routes}.'
        out.append(f'| **{label}** | {n(v["count"])} | {text} |')
    return '\n'.join(out)


def daily_block(t, findings=FINDINGS):
    window_end = t['window']['end']
    seen = set()
    out = ['| UTC Date | Outside Requests | AI-Targeted | Distinct Peers | Report & Snapshot |', '|---|---:|---:|---:|---|']
    for d in reversed(t['daily']):
        day = d['date']
        seen.add(day)
        partial = day == window_end[:10]
        label = f'{day} (partial UTC, to {window_end[11:16]})' if partial else day
        if (findings / day / 'README.md').exists():
            link = f'[Daily report]({day}/README.md)'
            if (findings / day / 'map.json').exists():
                link += f' · [map.json]({day}/map.json)'
        else:
            link = 'Not yet published'
        out.append(f'| {label} | {n(d["outside"])} | {n(d["ai"])} | {n(d["distinctAddresses"])} | {link} |')
    # Reports for days before the telemetry window carry no request counts.
    for report in sorted(findings.glob('????-??-??/README.md'), reverse=True):
        day = report.parent.name
        if day not in seen and day < t['daily'][0]['date']:
            out.append(f'| {day} | — | — | — | [Initial host report]({day}/README.md) |')
    return '\n'.join(out)


def replace_block(text, name, body):
    start, end = f'<!-- generated:{name} -->', f'<!-- /generated:{name} -->'
    a, b = text.find(start), text.find(end)
    if a < 0 or b < a:
        sys.exit(f'findings/README.md: missing {start} … {end}')
    return text[:a + len(start)] + '\n' + body + '\n' + text[b:]


def render(text, t, findings=FINDINGS):
    for name, body in (('totals', totals_block(t)), ('vectors', vectors_block(t)), ('daily', daily_block(t, findings))):
        text = replace_block(text, name, body)
    return text


def main():
    readme = FINDINGS / 'README.md'
    t = json.loads((FINDINGS / 'telemetry.json').read_text())
    old = readme.read_text()
    new = render(old, t)
    if new != old:
        readme.write_text(new)


if __name__ == '__main__':
    main()
