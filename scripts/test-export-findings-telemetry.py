#!/usr/bin/env python3
"""Focused synthetic tests for public engagement telemetry export."""

import datetime as dt
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
EXPORTER = ROOT / 'scripts/export-findings-telemetry.py'
OUTSIDE = '3001:dead:beef::1'
OPERATOR = '3001:dead:beef::2'
OWN_HOST = '3001:dead:beef::3'
LOOT = 'synthetic-loot-value-not-a-credential'
PRESENTED = 'synthetic-presented-value-not-a-credential'
ALLOWED_REF_FIELDS = {
    'id', 'state_limited', 'request_id', 'event', 'response_write',
    'response_sha256', 'issued_request_id', 'prerequisite', 'peer_change',
}
FORBIDDEN_FIELDS = {
    'peer', 'target', 'path', 'query', 'headers', 'body', 'user_agent',
    'user-agent', 'loot', 'credential', 'credentials',
}


def uid(number):
    return str(uuid.UUID(int=number, version=4))


def record(request_number, engagement_number, event, time, **changes):
    request_id = uid(request_number)
    row = {
        'time': time,
        'request_id': request_id,
        'peer': OUTSIDE,
        'method': 'POST',
        'target': f'/first?token={PRESENTED}',
        'route': '/first',
        'status': 200,
        'port': 3000,
        'headers': [['Authorization', f'Bearer {PRESENTED}']],
        'body': PRESENTED,
        'user_agent': 'synthetic-agent',
        'engagements': [{'id': uid(engagement_number), 'event': event}],
    }
    row.update(changes)
    return row


def walk_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk_keys(child)


class EngagementExportTest(unittest.TestCase):
    def test_sanitized_deterministic_timelines(self):
        eng_a, eng_b, eng_c = 0x100, 0x101, 0x102
        req_a1, req_a2 = 1, 2
        req_b1, req_b2 = 3, 4
        req_c1, req_c2 = 5, 6
        rows = [
            record(req_a2, eng_a, 'credential_presented', '2026-12-01T00:00:04+00:00',
                   route='/second', port=4000, response_write='unknown', response_sha256='b' * 64,
                   engagements=[{
                       'id': uid(eng_a), 'event': 'credential_presented',
                       'issued_request_id': uid(req_a1), 'prerequisite': 'partial_local_write',
                       'peer_change': False,
                   }]),
            record(req_b2, eng_b, 'credential_presented', '2026-12-01T00:00:04Z',
                   route='/second', port=4000, response_write='unknown', response_sha256='c' * 64,
                   engagements=[{
                       'id': uid(eng_b), 'event': 'credential_presented',
                       'issued_request_id': uid(req_b1), 'prerequisite': 'prerequisite_not_finalized',
                       'peer_change': True,
                   }]),
            record(req_c2, eng_c, 'credential_presented', '2026-12-01T00:00:05Z',
                   response_write='unknown', response_sha256='e' * 64),
            record(req_a1, eng_a, 'loot_issued', '2026-12-01T00:00:02Z',
                   loot=[LOOT, PRESENTED], response_write='partial_local_write', response_sha256='a' * 64,
                   engagements=[
                       {'id': 'not-a-uuid', 'event': 'loot_issued'},
                       {
                           'id': uid(eng_a), 'event': 'loot_issued',
                           'issued_request_id': uid(req_a1), 'state': 'state_limited',
                       },
                   ]),
            record(req_b1, eng_b, 'loot_issued', '2026-12-01T00:00:01Z',
                   loot=[LOOT, PRESENTED], response_write='complete_local_write', response_sha256='d' * 64,
                   engagements=[{
                       'id': uid(eng_b), 'event': 'loot_issued', 'issued_request_id': uid(req_b1),
                   }]),
            record(req_c1, eng_c, 'loot_issued', '2026-12-01T00:00:05Z',
                   response_write='complete_local_write', response_sha256='f' * 64),
            {
                'time': '2026-12-01T00:00:00Z', 'peer': OUTSIDE, 'route': '/legacy',
                'status': 200, 'port': 80, 'engagements': {'legacy': True},
            },
            record(20, 0x200, 'loot_issued', '2026-12-01T00:00:06Z',
                   peer=OPERATOR, user_agent='attackbox-operator-acceptance', body='operator/check synthetic'),
            record(21, 0x201, 'loot_issued', '2026-12-01T00:00:06Z', peer=OWN_HOST),
            record(22, 0x202, 'loot_issued', '2026-12-01T00:00:06Z', peer='127.0.0.1'),
        ]

        malformed = [
            {'id': uid(0x300), 'event': 'not_an_event'},
            {'id': uid(0x301), 'event': []},
            {'id': uid(0x302), 'event': 'loot_issued', 'state': 'complete'},
            {'id': uid(0x303), 'event': 'loot_issued', 'issued_request_id': 'not-a-uuid'},
            {'id': uid(0x304), 'event': 'loot_issued', 'prerequisite': []},
            {'id': uid(0x305), 'event': 'loot_issued', 'peer_change': 1},
        ]
        rows.append(record(30, 0x300, 'loot_issued', '2026-12-01T00:00:07Z', engagements=malformed))
        for number, changes in enumerate([
            {'request_id': 'not-a-uuid'},
            {'route': '/unsafe?token=' + PRESENTED},
            {'port': 'not-a-port'},
            {'port': 70000},
            {'response_write': []},
            {'response_write': 'client_received'},
            {'response_sha256': 'A' * 64},
            {'response_sha256': 'not-a-hash'},
        ], 40):
            rows.append(record(number, 0x300 + number, 'loot_issued', '2026-12-01T00:00:08Z', **changes))
        rows.append(record(60, 0x360, 'loot_issued', 'not-a-timestamp'))
        rows.append(record(61, 0x361, 'loot_issued', '2026-12-01T00:00:09Z', route=['/first']))

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'archive'
            archive.mkdir()
            (archive / 'capture-20261201.jsonl').write_text(
                ''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8'
            )

            def export(name):
                output = Path(tmp) / name
                result = subprocess.run(
                    ['python3', str(EXPORTER), '--archive', str(archive), '--own', OWN_HOST, '--out', str(output)],
                    cwd=ROOT, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(output.read_text(encoding='utf-8'))

            first = export('first.json')
            second = export('second.json')

        self.assertEqual(first['schemaVersion'], 2)
        self.assertNotIn('engagements', first)
        self.assertEqual(first['events'], second['events'])
        self.assertEqual(first['engagement_summary'], {'observed': 3, 'events': 6, 'state_limited': 1})
        refs = [event['engagement'] for event in first['events'] if 'engagement' in event]
        self.assertEqual(len(refs), 6)
        self.assertEqual({ref['id'] for ref in refs}, {uid(eng_a), uid(eng_b), uid(eng_c)})
        exported = json.dumps(first)
        for number in (0x200, 0x201, 0x202):
            self.assertNotIn(uid(number), exported)

        by_request = {ref['request_id']: ref for ref in refs}
        presented_a = by_request[uid(req_a2)]
        self.assertEqual(presented_a['event'], 'credential_presented')
        self.assertEqual(presented_a['issued_request_id'], uid(req_a1))
        self.assertEqual(presented_a['prerequisite'], 'partial_local_write')
        self.assertIs(presented_a['peer_change'], False)
        self.assertTrue(by_request[uid(req_a1)]['state_limited'])
        self.assertFalse(by_request[uid(req_b1)]['state_limited'])
        self.assertEqual(by_request[uid(req_b2)]['prerequisite'], 'prerequisite_not_finalized')
        self.assertIs(by_request[uid(req_b2)]['peer_change'], True)
        self.assertEqual(
            {ref.get('response_write') for ref in refs},
            {'complete_local_write', 'partial_local_write', 'unknown'},
        )

        for ref in refs:
            self.assertLessEqual(set(ref), ALLOWED_REF_FIELDS)
        self.assertFalse(set(walk_keys(refs)) & FORBIDDEN_FIELDS)
        self.assertNotIn(LOOT, exported)
        self.assertNotIn(PRESENTED, exported)
        self.assertNotIn(OUTSIDE, exported)
        self.assertNotIn('synthetic-agent', json.dumps(refs))
        self.assertTrue(all(event['hasQuery'] is True for event in first['events'] if 'engagement' in event))

    def test_entropy_scrubbing_preserves_benign_text(self):
        import runpy
        scrub_text = runpy.run_path(str(EXPORTER))['scrub_text']
        for token in (
            '0123456789abcdef0123456789abcdef',
            'abc123def456ghi789jkl012.mno_pqr567',
            '0a1b2c3d4e5f6a7b8c9d0e1f',
        ):
            self.assertEqual(scrub_text(token), '[redacted-secret]')
        self.assertEqual(scrub_text('PROJ=u:user02:0a1b2c3d4e5f6a7b8c9d0e1f'), 'PROJ=u:user02:[redacted-secret]')
        self.assertEqual(scrub_text('mysql://root:pw@db.example:3306/x'), 'mysql://[redacted-secret]@db.example:3306/x')
        self.assertEqual(scrub_text('ARG HF_TOKEN=abcdefghij'), 'ARG HF_TOKEN=[redacted-secret]')
        self.assertEqual(scrub_text('hf ' + 'hf_' + 'a' * 34), 'hf [redacted-secret]')
        for text in ('nonexistent-canary-998877', 'reply with exactly pong', '123456789012345678901234'):
            self.assertEqual(scrub_text(text), text)

    def test_scrub_removes_addresses_glued_to_other_characters(self):
        import runpy
        scrub_text = runpy.run_path(str(EXPORTER))['scrub_text']
        for text in ('curl http://203.0.113.7/pwn_203.0.113.7', 'a%2F%2F203.0.113.7:4000_x', 'v203.0.113.7'):
            self.assertNotIn('203.0.113.7', scrub_text(text))
        self.assertEqual(scrub_text('Chrome/120.0.6099.109'), 'Chrome/120.0.6099.109')

    def test_ledger_keeps_engagement_requests_up_to_the_cap(self):
        rows = [
            record(1000 + number, 0x1000 + number, 'loot_issued', f'2026-12-02T{number // 3600:02d}:{number % 3600 // 60:02d}:{number % 60:02d}Z',
                   body='', method='GET', route='/.env')
            for number in range(1010)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'archive'
            archive.mkdir()
            (archive / 'capture-20261202.jsonl').write_text(
                ''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8'
            )
            output = Path(tmp) / 'capped.json'
            result = subprocess.run(
                ['python3', str(EXPORTER), '--archive', str(archive), '--own', OWN_HOST, '--out', str(output)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(output.read_text(encoding='utf-8'))

        self.assertEqual(payload['engagement_summary']['observed'], 1010)
        linked = [event for event in payload['events'] if 'engagement' in event]
        self.assertEqual(len(linked), 1000)
        self.assertEqual(linked[-1]['engagement']['request_id'], uid(1000 + 1009))

    def test_relay_requests_publish_metadata_only(self):
        relay, kit, issuer = '3001:dead:beef::40', '3001:dead:beef::42', '3001:dead:beef::41'
        user_text = 'third-party user text that must stay private'
        chat = json.dumps({'model': 'gpt-4o', 'messages': [{'role': 'user', 'content': user_text}],
                           'tools': [{'type': 'function', 'function': {'name': 'private_tool'}}]})
        kit_chat = json.dumps({'model': 'gpt-4o', 'messages': [{'role': 'user', 'content': 'kit probe text'}]})
        borrowed = [{'id': uid(0x900), 'event': 'credential_presented', 'issued_request_id': uid(1), 'peer_change': True}]
        rows = [
            record(1, 0x900, 'loot_issued', '2026-12-05T04:08:00Z', peer=issuer, method='GET', route='/.env', body='', port=4000),
            # The relay's request before it presents the key is withheld too: the address is a relay.
            record(2, 0x900, 'credential_presented', '2026-12-05T04:10:00Z', peer=relay, route='/v1/chat/completions',
                   body=chat, port=4000, engagements=[]),
        ] + [
            record(10 + n, 0x900, 'credential_presented', f'2026-12-05T05:{n // 60:02d}:{n % 60:02d}Z', peer=relay,
                   route='/v1/chat/completions', body=chat, port=4000, engagements=borrowed)
            for n in range(100)
        ] + [
            # A toolkit that tries a borrowed key a few times is not a relay: its text stays published.
            record(200 + n, 0x900, 'credential_presented', f'2026-12-05T06:00:{n:02d}Z', peer=kit,
                   route='/v1/chat/completions', body=kit_chat, port=4000, engagements=borrowed)
            for n in range(5)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'archive'
            archive.mkdir()
            (archive / 'capture-20261205.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
            output = Path(tmp) / 'relay.json'
            result = subprocess.run(
                ['python3', str(EXPORTER), '--archive', str(archive), '--own', OWN_HOST, '--out', str(output)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            exported = output.read_text(encoding='utf-8')

        self.assertNotIn(user_text, exported)
        self.assertNotIn('private_tool', exported)
        self.assertIn('kit probe text', exported)
        events = json.loads(exported)['events']
        relayed = [e for e in events if e.get('relay')]
        self.assertEqual(len(relayed), 101)
        self.assertTrue(all(e['body'] == '' and e['promptPreview'] == '' and e['route'] == '/v1/chat/completions' for e in relayed))


if __name__ == '__main__':
    unittest.main()
