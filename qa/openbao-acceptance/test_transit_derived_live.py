import base64
import json
import time
import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from core_isolation import ScenarioFailure
import transit_derived_live as derived


class DerivedFixtureTests(unittest.TestCase):
    def test_requests_are_paced_before_submission_without_catchup_bursts(self):
        class Clock:
            now = 0.0
            def read(self):
                return self.now
            def sleep(self, delay):
                self.now += delay
        clock = Clock()
        starts = []
        durations = [0.0, 0.003, 0.025, 0.0] * 12
        class Client:
            def request(self, *args):
                starts.append(clock.now)
                clock.now += durations[len(starts) - 1]
                class Response:
                    status = 200
                    body = {}
                return Response()
        rows = []
        with patch.object(time, "monotonic", clock.read), patch.object(time, "sleep", clock.sleep):
            trace = derived.Trace(Client(), rows)
            for index in range(len(durations)):
                trace.call("pacing." + str(index), "POST", "fixture", 200, {})
        self.assertEqual(len(starts), len(durations))
        self.assertEqual(len(rows), len(durations))
        self.assertTrue(all(row["passed"] for row in rows))
        self.assertTrue(all(right - left >= 1 / 100 - 1e-12
                            for left, right in zip(starts, starts[1:])))

    def test_rate_refusal_and_unknown_transport_result_are_never_retried(self):
        for failure in (None, TimeoutError("synthetic transport outcome")):
            with self.subTest(transport_failure=failure is not None):
                calls = []
                class Client:
                    def request(self, *args):
                        calls.append(args)
                        if failure is not None:
                            raise failure
                        class Response:
                            status = 429
                            body = {"errors": ["synthetic refusal"]}
                        return Response()
                rows = []
                with self.assertRaises(ScenarioFailure if failure is None else TimeoutError):
                    derived.Trace(Client(), rows).call("mount", "POST", "fixture", 200, {})
                self.assertEqual(len(calls), 1)
                if failure is None:
                    self.assertEqual(rows, [{"case": "derived270.mount", "status": 429, "passed": False}])
                else:
                    self.assertEqual(rows, [])

    def test_trace_failure_does_not_copy_service_body_into_rows(self):
        class Client:
            def request(self, *args):
                class Response:
                    status = 500
                    body = {"synthetic_credential": "fixture-secret-marker", "ciphertext": "fixture-cipher-marker"}
                return Response()
        rows = []
        with self.assertRaises(ScenarioFailure):
            derived.Trace(Client(), rows).call("failure", "POST", "fixture", 200, {})
        report = json.dumps(rows)
        self.assertTrue("fixture-secret-marker" not in report)
        self.assertTrue("fixture-cipher-marker" not in report)
        self.assertEqual(set(rows[0]), {"case", "status", "passed"})

    def test_independent_decrypt_rejects_wrong_context_and_aad(self):
        master, context, message, aad = bytes(range(32)), b"synthetic context", b"synthetic message", b"synthetic AAD"
        key = derived.material("aes256-gcm96", master, context, True, False)
        nonce = bytes(12)
        wire = "vault:v1:" + base64.b64encode(nonce + AESGCM(key).encrypt(nonce, message, aad)).decode()
        self.assertTrue(derived.independent_decrypt("aes256-gcm96", master, context, True, False, wire, aad) == message)
        with self.assertRaises(InvalidTag):
            derived.independent_decrypt("aes256-gcm96", master, b"wrong context", True, False, wire, aad)
        with self.assertRaises(InvalidTag):
            derived.independent_decrypt("aes256-gcm96", master, context, True, False, wire, b"wrong AAD")


if __name__ == "__main__":
    unittest.main()
