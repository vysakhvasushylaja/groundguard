import unittest

from verifier import check, sign

TEST_KEYS = {"SAT-01": b"unit-test-only-key-1", "SAT-02": b"unit-test-only-key-2"}


def make(node, seq, alt=550.0, key=None):
    packet = {"node_id": node, "sequence_number": seq, "altitude_km": alt}
    return {"packet": packet, "signature": sign(packet, key or TEST_KEYS[node])}


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.last = {}

    def test_valid_message_is_accepted(self):
        self.assertEqual(check(make("SAT-01", 1), TEST_KEYS, self.last), (True, "ok"))

    def test_tampered_value_is_rejected(self):
        m = make("SAT-01", 1)
        m["packet"]["altitude_km"] = 900.0
        self.assertEqual(check(m, TEST_KEYS, self.last), (False, "bad_hmac"))

    def test_replay_is_rejected(self):
        m = make("SAT-01", 5)
        self.assertEqual(check(m, TEST_KEYS, self.last), (True, "ok"))
        self.assertEqual(check(m, TEST_KEYS, self.last), (False, "replay"))

    def test_changed_sequence_breaks_hmac_and_leaves_counter_alone(self):
        m = make("SAT-01", 5)
        m["packet"]["sequence_number"] = 99
        self.assertEqual(check(m, TEST_KEYS, self.last), (False, "bad_hmac"))
        self.assertEqual(check(make("SAT-01", 6), TEST_KEYS, self.last), (True, "ok"))

    def test_unknown_node_is_rejected(self):
        m = make("SAT-09", 1, key=b"attacker-key")
        self.assertEqual(check(m, TEST_KEYS, self.last), (False, "unknown_node"))

    def test_counters_are_per_node(self):
        self.assertEqual(check(make("SAT-01", 10), TEST_KEYS, self.last), (True, "ok"))
        self.assertEqual(check(make("SAT-02", 1), TEST_KEYS, self.last), (True, "ok"))

    def test_malformed_input_is_rejected(self):
        for bad in (None, [], {}, {"packet": {}, "signature": 1}):
            self.assertFalse(check(bad, TEST_KEYS, self.last)[0])


if __name__ == "__main__":
    unittest.main()
