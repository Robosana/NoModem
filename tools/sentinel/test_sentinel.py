#!/usr/bin/env python3
"""Host tests for the Sentinel dashboard: python3 -m unittest -v test_sentinel.py"""

import json
import tempfile
import unittest
from pathlib import Path

from sentinel import SentinelState


class SentinelStateTest(unittest.TestCase):
    def test_ignores_unrelated_and_malformed_lines(self):
        state = SentinelState()
        self.assertFalse(state.ingest_line("I (123) boot: hello\n"))
        self.assertFalse(state.ingest_line("SENTINEL_OBS {not json}\n"))
        self.assertIsNone(state.last_seen)

    def test_observation_and_status(self):
        state = SentinelState()
        self.assertTrue(state.ingest_line(
            'I (1) sentinel: SENTINEL_OBS {"type":"cell_info","plmn":"310-260"}\n'))
        self.assertTrue(state.ingest_line(
            'SENTINEL_STATUS {"state":"monitoring"}\n'))
        snap = state.snapshot()
        self.assertEqual(snap["health"], "ok")
        self.assertEqual(len(snap["observations"]), 1)
        self.assertEqual(snap["observations"][0]["data"]["plmn"], "310-260")
        self.assertIsNotNone(snap["last_seen"])

    def test_alert_severity_controls_health(self):
        state = SentinelState()
        state.ingest_line('SENTINEL_STATUS {"state":"monitoring"}\n')
        state.ingest_line(
            'SENTINEL_ALERT {"severity":"informational","severity_id":0,"message":"note"}\n')
        self.assertEqual(state.snapshot()["health"], "ok")
        self.assertEqual(state.snapshot()["alert_count"], 0)
        state.ingest_line(
            'SENTINEL_ALERT {"severity":"high","severity_id":3,"message":"2G redirect"}\n')
        snap = state.snapshot()
        self.assertEqual(snap["health"], "alert")
        self.assertEqual(snap["alert_count"], 1)
        self.assertEqual(snap["alerts"][-1]["data"]["message"], "2G redirect")

    def test_passive_lines_and_mode(self):
        state = SentinelState()
        self.assertTrue(state.ingest_line(
            'PASSIVE_STATUS {"mode":"passive","state":"learning","scan":1}\n'))
        self.assertTrue(state.ingest_line(
            'PASSIVE_OBS {"type":"cell","mode":"passive","khz":2140000,"pci":37,'
            '"plmn":["310-260"],"sib_types":[3,5,7]}\n'))
        self.assertTrue(state.ingest_line(
            'PASSIVE_ALERT {"severity":"informational","severity_id":0,'
            '"code":9,"name":"incomplete_sib","message":"short SIB chain"}\n'))
        snap = state.snapshot()
        self.assertEqual(snap["health"], "ok")
        self.assertEqual(snap["status"]["mode"], "passive")
        self.assertEqual(snap["observations"][0]["data"]["khz"], 2140000)
        self.assertEqual(snap["alerts"][0]["data"]["name"], "incomplete_sib")
        self.assertEqual(snap["alert_count"], 0)

    def test_jsonl_log_and_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sentinel.jsonl"
            state = SentinelState(str(path))
            state.ingest_line('SENTINEL_STATUS {"state":"monitoring"}\n')
            state.ingest_line('SENTINEL_OBS {"type":"nas_identity_request"}\n')
            state.close()
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["kind"], "status")
            self.assertEqual(json.loads(lines[1])["kind"], "obs")
            self.assertIn(b"nas_identity_request", state.log_bytes())


if __name__ == "__main__":
    unittest.main()