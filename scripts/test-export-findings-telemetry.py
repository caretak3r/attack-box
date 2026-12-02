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
ALLOWED_EVENT_FIELDS = {
    'time', 'request_id', 'event', 'route', 'port', 'response_write',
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
                   loot=[LOOT], response_write='partial_local_write', response_sha256='a' * 64,
                   engagements=[
                       {'id': 'not-a-uuid', 'event': 'loot_issued'},
                       {
                           'id': uid(eng_a), 'event': 'loot_issued',
                           'issued_request_id': uid(req_a1), 'state': 'state_limited',
                       },
                   ]),
            record(req_b1, eng_b, 'loot_issued', '2026-12-01T00:00:01Z',
                   loot=[LOOT], response_write='complete_local_write', response_sha256='d' * 64,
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
        self.assertEqual(first['engagements'], second['engagements'])
        timelines = first['engagements']
        self.assertEqual(first['engagement_summary'], {'observed': 3, 'events': 6, 'state_limited': 1, 'exported': 3})
        self.assertEqual([item['engagement_id'] for item in timelines], [uid(eng_c), uid(eng_a), uid(eng_b)])
        self.assertNotIn(uid(0x200), json.dumps(timelines))
        self.assertNotIn(uid(0x201), json.dumps(timelines))
        self.assertNotIn(uid(0x202), json.dumps(timelines))

        by_id = {item['engagement_id']: item for item in timelines}
        self.assertEqual(by_id[uid(eng_a)]['event_count'], 2)
        self.assertTrue(by_id[uid(eng_a)]['state_limited'])
        self.assertFalse(by_id[uid(eng_b)]['state_limited'])
        self.assertEqual(by_id[uid(eng_a)]['first_seen'], '2026-12-01T00:00:02Z')
        self.assertEqual(by_id[uid(eng_a)]['last_seen'], '2026-12-01T00:00:04Z')
        self.assertEqual(by_id[uid(eng_a)]['events'][1]['issued_request_id'], uid(req_a1))
        self.assertEqual(by_id[uid(eng_a)]['events'][1]['prerequisite'], 'partial_local_write')
        self.assertIs(by_id[uid(eng_a)]['events'][1]['peer_change'], False)
        self.assertEqual(by_id[uid(eng_b)]['events'][1]['prerequisite'], 'prerequisite_not_finalized')
        self.assertIs(by_id[uid(eng_b)]['events'][1]['peer_change'], True)
        self.assertEqual(
            [event['request_id'] for event in by_id[uid(eng_c)]['events']],
            sorted([uid(req_c1), uid(req_c2)]),
        )
        self.assertEqual(
            {event.get('response_write') for item in timelines for event in item['events']},
            {'complete_local_write', 'partial_local_write', 'unknown'},
        )

        for item in timelines:
            self.assertEqual(set(item), {'engagement_id', 'first_seen', 'last_seen', 'event_count', 'state_limited', 'events'})
            times = [dt.datetime.fromisoformat(event['time'].replace('Z', '+00:00')) for event in item['events']]
            self.assertEqual(times, sorted(times))
            for event in item['events']:
                self.assertLessEqual(set(event), ALLOWED_EVENT_FIELDS)
        exported = json.dumps(timelines)
        self.assertFalse(set(walk_keys(timelines)) & FORBIDDEN_FIELDS)
        self.assertNotIn(LOOT, exported)
        self.assertNotIn(PRESENTED, exported)
        self.assertNotIn(OUTSIDE, exported)
        self.assertNotIn('synthetic-agent', exported)


    def test_entropy_scrubbing_preserves_benign_text(self):
        import runpy
        scrub_text = runpy.run_path(str(EXPORTER))['scrub_text']
        for token in (
            '0123456789abcdef0123456789abcdef',
            'abc123def456ghi789jkl012.mno_pqr567',
        ):
            self.assertEqual(scrub_text(token), '[redacted-secret]')
        for text in ('nonexistent-canary-998877', 'reply with exactly pong'):
            self.assertEqual(scrub_text(text), text)

    def test_bounds_keep_complete_summaries(self):
        rows = [
            record(1000 + number, 0x1000 + number, 'loot_issued', f'2026-12-02T00:00:{number:02d}Z')
            for number in range(55)
        ]
        rows.extend(
            record(2000 + number, 0x2000, 'loot_issued', f'2026-12-02T01:00:{number:02d}Z')
            for number in range(40)
        )
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'archive'
            archive.mkdir()
            (archive / 'capture-20261202.jsonl').write_text(
                ''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8'
            )
            output = Path(tmp) / 'bounded.json'
            result = subprocess.run(
                ['python3', str(EXPORTER), '--archive', str(archive), '--own', OWN_HOST, '--out', str(output)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(output.read_text(encoding='utf-8'))
            timelines = payload['engagements']

        self.assertEqual(payload['engagement_summary'], {'observed': 56, 'events': 95, 'state_limited': 0, 'exported': 50})
        self.assertEqual(len(timelines), 50)
        self.assertEqual(timelines[0]['engagement_id'], uid(0x2000))
        self.assertEqual(timelines[-1]['engagement_id'], uid(0x1006))
        bounded = timelines[0]
        self.assertEqual(bounded['event_count'], 40)
        self.assertEqual(len(bounded['events']), 32)
        self.assertEqual(bounded['first_seen'], '2026-12-02T01:00:00Z')
        self.assertEqual(bounded['last_seen'], '2026-12-02T01:00:39Z')
        self.assertEqual(bounded['events'][0]['time'], '2026-12-02T01:00:08Z')
        self.assertEqual(bounded['events'][-1]['time'], '2026-12-02T01:00:39Z')


if __name__ == '__main__':
    unittest.main()
