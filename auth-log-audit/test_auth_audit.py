import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import auth_audit as aa

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "ejemplo_auth.log")


class ParserTests(unittest.TestCase):
    def feed(self, *lines):
        rep = aa.Report()
        rep.feed(lines)
        return rep

    def test_failed_password(self):
        rep = self.feed("Dec  8 03:10:01 h sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2")
        self.assertEqual(rep.by_ip["10.0.0.5"].failed, 1)
        self.assertEqual(rep.by_ip["10.0.0.5"].users_tried["root"], 1)

    def test_invalid_user_is_not_parsed_as_user_named_invalid(self):
        rep = self.feed("Dec  8 03:10:01 h sshd[1]: Failed password for invalid user admin from 10.0.0.6 port 22 ssh2")
        st = rep.by_ip["10.0.0.6"]
        self.assertEqual(st.users_tried["admin"], 1)
        self.assertNotIn("invalid", st.users_tried)
        self.assertIn("admin", st.invalid_users)

    def test_iso_timestamp_and_ipv6(self):
        rep = self.feed("2026-12-08T03:10:01.123456+01:00 h sshd[1]: Failed publickey for git from 2001:db8::1 port 22 ssh2")
        self.assertEqual(rep.by_ip["2001:db8::1"].failed, 1)

    def test_non_sshd_lines_ignored(self):
        rep = self.feed("Dec  8 03:10:01 h CRON[1]: Failed password for root from 10.0.0.5 port 22 ssh2")
        self.assertEqual(rep.sshd_lines, 0)
        self.assertEqual(len(rep.by_ip), 0)

    def test_accepted_after_bruteforce_is_flagged(self):
        lines = [f"Dec  8 03:10:{i:02d} h sshd[1]: Failed password for bob from 10.0.0.9 port 22 ssh2" for i in range(5)]
        lines.append("Dec  8 03:11:00 h sshd[1]: Accepted password for bob from 10.0.0.9 port 22 ssh2")
        rep = self.feed(*lines)
        self.assertEqual([ip for ip, _ in rep.compromised(5)], ["10.0.0.9"])
        self.assertEqual(rep.compromised(6), [])


class SampleLogTests(unittest.TestCase):
    def test_sample_report(self):
        rep = aa.Report()
        with open(SAMPLE, encoding="utf-8") as fh:
            rep.feed(fh)
        data = rep.to_dict(5)
        ips = [s["ip"] for s in data["suspects"]]
        self.assertEqual(ips, ["203.0.113.45", "2001:db8::bad", "198.51.100.7"])
        self.assertEqual(data["suspects"][0]["failed_attempts"], 47)
        self.assertEqual(data["possible_compromise"], ["2001:db8::bad"])
        self.assertNotIn("192.168.1.20", ips)  # 3 fallos: por debajo del umbral

    def test_block_rules(self):
        self.assertEqual(aa.block_rules(["1.2.3.4"], "ufw"), ["sudo ufw deny from 1.2.3.4 to any port 22 proto tcp"])
        self.assertEqual(aa.block_rules(["2001:db8::1"], "iptables"), ["sudo ip6tables -A INPUT -s 2001:db8::1 -p tcp --dport 22 -j DROP"])

    def test_cli_json_and_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            with redirect_stdout(io.StringIO()):
                code = aa.main(["-f", SAMPLE, "--json", out])
            self.assertEqual(code, 1)
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["threshold"], 5)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(aa.main(["-f", SAMPLE, "--threshold", "100"]), 0)


if __name__ == "__main__":
    unittest.main()
