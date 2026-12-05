#!/usr/bin/env python3
"""Synthetic tests for the findings README generator."""

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('render', ROOT / 'scripts/render-findings-readme.py')
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)

README = 'intro\n' + ''.join(f'<!-- generated:{n} -->\nold\n<!-- /generated:{n} -->\nprose {n}\n' for n in ('totals', 'vectors', 'daily'))


def day(date, outside, falco):
    return {'date': date, 'outside': outside, 'ai': 1, 'distinctAddresses': 2,
            'hostSecurity': {'falco': falco, 'egressBlock': 3}}


def telemetry():
    return {
        'generatedAt': '2026-12-05T01:02:03Z',
        'window': {'end': '2026-12-04T01:00:00Z'},
        'totals': {'outsideRequests': 1234, 'aiRequests': 5, 'distinctActors': 6, 'distinctAiActors': 7,
                   'toolHijackRequests': 1, 'mcpRequests': 2, 'openWebuiRceRequests': 3, 'comfyUiRequests': 4,
                   'canaryFingerprintRequests': 5, 'hostSecurity': {'egressBlock': 9, 'falco': 8}},
        'vectors': [{'id': 'web_recon', 'tier': 0, 'isAi': False, 'count': 10, 'topRoutes': [{'route': 'GET /', 'count': 4}]},
                    {'id': 'tool_hijack', 'tier': 6, 'isAi': True, 'count': 1, 'topRoutes': []}],
        'daily': [day('2026-12-03', 1000, 8), day('2026-12-04', 234, 0)],
    }


class RenderTest(unittest.TestCase):
    def test_blocks_and_prose(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)
            (f / '2026-12-03').mkdir()
            (f / '2026-12-03/README.md').write_text('r')
            (f / '2026-11-24').mkdir()
            (f / '2026-11-24/README.md').write_text('r')
            out = render.render(README, telemetry(), f)
            self.assertEqual(out, render.render(out, telemetry(), f))
        self.assertIn('| Outside HTTP requests | 1,234 |', out)
        self.assertIn('Falco runtime events (none after Dec 3) | 8 |', out)
        self.assertIn('| 2026-12-04 (partial UTC, to 01:00) | 234 | 1 | 2 | Not yet published |', out)
        self.assertIn('[Daily report](2026-12-03/README.md)', out)
        self.assertIn('[Initial host report](2026-11-24/README.md)', out)
        self.assertLess(out.index('Tool-Calling'), out.index('Web & Infra'))
        self.assertIn('Top routes: `GET /` (4).', out)
        for n in ('totals', 'vectors', 'daily'):
            self.assertIn(f'prose {n}\n', out)

    def test_missing_marker_exits(self):
        with self.assertRaises(SystemExit):
            render.render('no markers', telemetry())


if __name__ == '__main__':
    unittest.main()
