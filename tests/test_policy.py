import unittest
from policy import TrafficKey, RateTracker, monitoring_rules, candidate_from_alert, HOSTS

class PolicyTests(unittest.TestCase):
    def test_exact_tcp(self):
        key = TrafficKey(1, "10.0.0.1", 6, 80)
        self.assertEqual(key.match_fields(), {"in_port": 1, "eth_type": 2048,
            "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2", "ip_proto": 6, "tcp_dst": 80})
        self.assertFalse(key.covers(TrafficKey(1, "10.0.0.1", 1)))
        self.assertFalse(key.covers(TrafficKey(3, "10.0.0.3", 6, 80)))
        self.assertFalse(key.covers(TrafficKey(1, "10.0.0.1", 6, 5201)))

    def test_spoof(self):
        key = candidate_from_alert(HOSTS[1][1], "10.0.0.3", "10.0.0.2", 6, 80)
        self.assertIsNotNone(key)
        self.assertEqual(key.in_port, 1)
        self.assertNotIn("ipv4_src", key.match_fields())
        self.assertTrue(key.covers(TrafficKey(1, "10.0.0.1", 6, 80)))
        self.assertFalse(key.covers(TrafficKey(3, "10.0.0.3", 6, 80)))

    def test_scope_and_validation(self):
        self.assertIsNone(candidate_from_alert(HOSTS[1][1], "10.0.0.1", "192.0.2.1", 1))
        self.assertIsNone(candidate_from_alert("00:00:00:00:00:ff", "10.0.0.1", "10.0.0.2", 1))
        self.assertIsNone(candidate_from_alert(HOSTS[2][1], "10.0.0.2", "10.0.0.2", 6, 80))
        self.assertIsNone(candidate_from_alert(HOSTS[1][1], "not-an-ip", "10.0.0.2", 1))
        self.assertIsNone(candidate_from_alert(HOSTS[1][1], "10.0.0.1", "10.0.0.2", 17))
        self.assertEqual(candidate_from_alert(HOSTS[3][1], "10.0.0.3", "10.0.0.2", 17, 9999).dport, 9999)

    def test_monitor_priorities(self):
        rules = dict((key, priority) for priority, key in monitoring_rules())
        self.assertEqual(len(rules), len(list(monitoring_rules())))
        self.assertEqual(len(rules), 44)
        self.assertGreater(rules[TrafficKey(1, "10.0.0.1", 6, 80)],
                           rules[TrafficKey(1, "10.0.0.1", 6)])
        self.assertGreater(rules[TrafficKey(1, "10.0.0.1", 6)],
                           rules[TrafficKey(1, None, 6, 80)])

class RateTests(unittest.TestCase):
    def setUp(self):
        self.key = TrafficKey(1, "10.0.0.1", 1)
        self.tracker = RateTracker({1: 100}, consecutive=2, max_gap=4)

    def sample(self, count, ts, blocked=()):
        return self.tracker.sample({self.key: count}, ts, blocked)

    def test_delta_and_two_intervals(self):
        self.assertEqual(self.sample(9000, 0), [])
        self.assertEqual(self.sample(9150, 1)[0][1:], (150.0, 1, False))
        self.assertEqual(self.sample(9400, 2)[0][1:], (250.0, 2, True))

    def test_real_elapsed_time(self):
        self.sample(0, 0)
        self.assertEqual(self.sample(200, 2)[0][1:], (100.0, 0, False))

    def test_reset_after_low_window(self):
        self.sample(0, 0)
        self.sample(150, 1)
        self.assertFalse(self.sample(190, 2)[0][3])
        self.assertEqual(self.sample(500, 3)[0][2], 1)

    def test_counter_reset_and_gap(self):
        self.sample(500, 0)
        self.assertEqual(self.sample(1, 1), [])
        self.assertEqual(self.sample(1000, 7), [])
        self.assertEqual(self.sample(1200, 8)[0][2], 1)

    def test_blocked(self):
        self.sample(0, 0)
        self.assertEqual(self.sample(300, 1, [self.key])[0][2:], (0, False))
        self.assertEqual(self.sample(600, 2)[0][2:], (1, False))

    def test_missing_and_invalid_counter(self):
        self.sample(0, 0)
        self.tracker.sample({}, 1)
        self.assertEqual(self.sample(1000, 2), [])
        self.assertEqual(self.sample(2**64-1, 3), [])
        self.assertEqual(self.sample(3000, 4), [])

if __name__ == "__main__":
    unittest.main()
