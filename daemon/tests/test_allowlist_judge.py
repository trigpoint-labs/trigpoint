# SPDX-License-Identifier: Apache-2.0
"""The signed allowlist's judge in the daemon (D24, PREREG_ALLOWLIST_V1.md): the `net` cap's form (AL17), the address
policy (AL5, AL28), limits and leases (AL9), the flood bounds (AL13), the pause (AL16), the model-API warning (AL14),
and the record's hosts for allowlist import --from-record (AL19, AL28). In process, with a test clock; the proxy's
own lines are in test_allowlist_proxy.py."""
import json
import os
import unittest

from kit import Rig

from trigpoint_daemon import cli, core, keeper as K, net as N
from trigpoint_disc import jcs, place


def sign_caps(d, rig, caps):
    v = d.caps_view(caps)
    d.k.record(v["decision_hash"], K.webauthn_approval(rig.mac_key, rig.assert_on(v["decision_hash"])), "local page")


def rows(d, *types):
    d.k.flush()
    return [r for r in d.k.rows("calls") if not types or r["type"] in types]


class Form(unittest.TestCase):
    """AL17: the daemon refuses to sign a list that isn't in its one form, naming the entry."""

    def bad(self, hosts=None, **more):
        net = {"hosts": hosts or {}}
        net.update(more)
        why = N.net_problem(net)
        self.assertIsNotNone(why, net)
        return why

    def test_refused_forms(self):
        self.assertIn("wildcard", self.bad({"*.example.com": {}}))
        self.assertIn("write it as api.example.com", self.bad({"API.example.com": {}}))
        self.assertIn("ASCII", self.bad({"café.example": {}}))
        self.assertIn("all digits", self.bad({"host.123": {}}))
        self.assertIn("can't be signed", self.bad({"10.0.0.1": {}}))
        self.assertIn("can't be signed", self.bad({"127.0.0.1:784": {}}))
        self.assertIn("can't be signed", self.bad({"[::1]": {}}))
        self.assertIn("can't be signed", self.bad({"localhost": {}}))
        self.assertIn("port is 1 to 65535", self.bad({"api.example.com:0": {}}))
        self.assertIn("port is 1 to 65535", self.bad({"api.example.com:70000": {}}))
        # plain HTTP isn't carried in v1 (PREREG Amendment 1, AL17)
        self.assertIn("plain HTTP isn't carried", self.bad({"api.example.com": {"http": 1}}))
        self.assertIn("plain HTTP isn't carried", self.bad({"prices.example:80": {"http": 1}}))
        # names only a private network resolves (round 1 review, L5), and the cloud metadata addresses (L2)
        for name in ("db.internal", "printer.local", "nas.lan", "box.home.arpa", "svc.cluster.svc", "a.localdomain"):
            self.assertIn("private network", self.bad({name: {}}), name)
        for ip in ("168.63.129.16", "[::7f00:1]", "[::ffff:0:7f00:1]", "[::a9fe:a9fe]"):
            self.assertIn("can't be signed", self.bad({ip: {}}), ip)
        self.assertIn("learn mode isn't in this version", self.bad(learn={"until": "2027-01-01T00:00:00Z"}))
        self.assertIn("at most 256", self.bad({"h%d.example.com" % i: {} for i in range(257)}))
        self.assertIn("isn't a field", self.bad({"api.example.com": {"requests_day": 5}}))
        self.assertIn("whole number", self.bad({"api.example.com": {"up_bytes_day": -1}}))
        self.assertIn("same host and port", self.bad({"api.example.com": {}, "api.example.com:443": {}}))
        self.assertIn("isn't a limit", self.bad(limits={"bytes": 5}))

    def test_whole_numbers_are_bounded(self):
        """Round 3 review, L4: past 2^53-1 a limit is refused, naming the entry, before the disc sees it."""
        self.assertIn("'a.example': up_bytes_day is a whole number from 0 to 2^53-1",
                      self.bad({"a.example": {"up_bytes_day": 2 ** 60}}))
        self.assertIn("net.limits.open_max is a whole number from 0 to 2^53-1", self.bad(limits={"open_max": 2 ** 70}))
        self.assertIsNone(N.net_problem({"hosts": {"a.example": {"up_bytes_day": 2 ** 53 - 1}}}))

    def test_model_apis_by_name_and_suffix(self):
        """AL14 as amended (PREREG Amendment 3; round 3 review, L5)."""
        for h in ("api.anthropic.com", "api.openai.com", "eu.api.openai.com", "bedrock-runtime.us-east-1.amazonaws.com",
                  "bedrock-runtime-fips.us-east-1.amazonaws.com", "bedrock-runtime.us-east-1.api.aws",
                  "bedrock.us-east-1.api.aws", "bedrock-mantle.us-east-1.api.aws", "res.openai.azure.com",
                  "res.cognitiveservices.azure.com", "res.services.ai.azure.com", "aiplatform.googleapis.com",
                  "us-central1-aiplatform.googleapis.com", "europe-west4.aiplatform.googleapis.com",
                  "generativelanguage.googleapis.com", "api.mistral.ai", "openrouter.ai", "api.groq.com", "api.x.ai",
                  "api.deepseek.com", "api.perplexity.ai", "api.moonshot.ai", "api.minimax.io",
                  "router.huggingface.co", "models.github.ai", "models.inference.ai.azure.com",
                  "integrate.api.nvidia.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com",
                  "api.sambanova.ai", "api.hyperbolic.xyz", "api.replicate.com", "api.ai21.com", "open.bigmodel.cn",
                  "gateway.ai.cloudflare.com", "bedrock-runtime.cn-north-1.amazonaws.com.cn"):
            self.assertTrue(N.model_api(h), h)
        for h in ("api.github.com", "s3.us-east-1.amazonaws.com", "api.aws", "storage.googleapis.com",
                  "x.ai.example", "huggingface.co", "api.telegram.org"):
            self.assertFalse(N.model_api(h), h)

    def test_good_forms(self):
        self.assertIsNone(N.net_problem({"hosts": {
            "api.telegram.org": {}, "node.chain.example:8545": {"up_bytes_day": 5}, "prices.example:80": {},
            "launch.example": {"ask": 1}, "xn--caf-dma.example": {}, "8.8.8.8:853": {},
            "[2606:4700:4700::1111]": {}}, "limits": {"open_max": 8}}))


class Addresses(unittest.TestCase):
    """AL5 (the address policy, as the proxy applies it) and the spellings of an address."""

    def test_refused(self):
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", ".".join(("100", "64", "0", "1")), "0.0.0.0", "::1", "fe80::1",
                   "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "192.168.1.1", "172.16.0.5",
                   "224.0.0.1", "fc00::1", "2001:db8::1", ".".join(("198", "18", "0", "1")), "203.0.113.5", "64:ff9b::a00:1",
                   "::7f00:1", "::a9fe:a9fe", "::ffff:0:7f00:1", "::ffff:0:a9fe:a9fe", "::", "168.63.129.16"):
            self.assertIsNotNone(N.addr_refused(ip), ip)
        self.assertIsNotNone(N.addr_refused("8.8.8.8", own={"8.8.8.8"}))

    def test_public(self):
        for ip in ("64:ff9b::808:808", "64:ff9b:1::808:808", "2002:808:808::1", "2001:0:4136:e378::1",
                   "::ffff:8.8.8.8"):
            # round 6 review, L5: an IPv6 form carrying an IPv4 address is refused, even a public one inside
            self.assertIn("IPv4 address in an IPv6 form", N.addr_refused(ip), ip)
        for ip in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
            self.assertIsNone(N.addr_refused(ip), ip)

    def test_not_globally_reachable(self):
        """Round 8 review, L7: IANA's special-purpose registry's blocks that aren't globally reachable and that
        Python takes as global: SRv6 segment ids (5f00::/16) and the dummy prefix (100:0:0:1::/64)."""
        for ip in ("5f00::1", "5f00:ffff::1", "100:0:0:1::1", "100::1", "3fff::1", "2001:20::1", "fec0::1"):
            self.assertIsNotNone(N.addr_refused(ip), ip)
        for ip in ("5f01::1", "100:0:0:2::1", "2620:4f:8000::1"):
            self.assertIsNone(N.addr_refused(ip), ip)

    def test_spellings(self):
        for h in ("127.1", "2130706433", "0x7f.1", "0x7f000001", "127.0.0.1."):
            self.assertEqual(N.normalise_host(h), ("v4", "127.0.0.1"), h)
        self.assertEqual(N.normalise_host("API.Example.COM."), ("name", "api.example.com"))
        self.assertEqual(N.normalise_host("[::FFFF:127.0.0.1]"), ("v6", "::ffff:127.0.0.1"))
        for h in ("a..b", "-a.example", "a_b.example", "x.123", "", "a b"):
            with self.assertRaises(ValueError, msg=h):
                N.normalise_host(h)

    def test_proposable(self):
        self.assertIsNone(N.proposable("api.example.com"))
        for h in ("localhost", "box.localhost", "intranet", "10.1.2.3", "127.0.0.1", "::1", "169.254.169.254"):
            self.assertIsNotNone(N.proposable(h), h)


class Judge(unittest.TestCase):
    def setUp(self):
        self.t = [1_800_000_000.0]
        self.rig = Rig()
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)

    def tearDown(self):
        self.d._stop = True

    def caps(self, net):
        c = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")))
        c["net"] = net
        sign_caps(self.d, self.rig, c)

    def open(self, host, port=443, kind="tls", cid=None):
        cid = cid or os.urandom(8).hex()
        return cid, self.d.net.open(cid, host, port, kind, "b0")

    def test_no_list_no_host(self):
        _, v = self.open("api.example.com")
        self.assertEqual((v["verdict"], v["why"]), ("refused", "not-listed"))

    def test_unreadable_list_refuses_everything(self):
        # a list written into the place by hand isn't signed: the place isn't sound; a list the daemon can't read is
        # refused when signed, so a signed unreadable one is made by changing what the judge reads
        self.caps({"hosts": {"api.example.com": {}}})
        self.d.net.list = lambda: False
        _, v = self.open("api.example.com")
        self.assertEqual(v["why"], "list-unreadable")

    def test_limits_and_leases(self):
        """AL9: a host's up_bytes_day is never passed: the leases add up to it, and the next connection is refused
        until the next day."""
        self.caps({"hosts": {"up.example": {"up_bytes_day": 10000, "conns_day": 3},
                             "down.example": {"down_bytes_day": 5000}}, "limits": {"up_bytes_day": 50000}})
        cid, v = self.open("up.example")
        self.assertEqual(v["verdict"], "allowed")
        self.assertEqual(v["lease_up"], 2500)           # a quarter of what is left, so others can share it
        sent, lease = 0, v["lease_up"]
        for _ in range(100):                            # a sender that uses each lease whole, then asks again
            sent = lease
            m = self.d.net.more(cid, sent, 10)
            if m["lease_up"] == lease:
                break
            lease = m["lease_up"]
        self.assertEqual(lease, 10000)                  # every lease together: the day's limit, never more
        self.assertIn("up_bytes_day of up.example", m["over_up"])
        self.d.net.close(cid, 25000, 10, "cut: up_bytes_day")   # a say of more than its lease is cut to it
        self.assertEqual(self.d.net.today()["used"]["up.example"]["up"], 10000)
        _, v = self.open("up.example")
        self.assertEqual((v["verdict"], v["why"]), ("refused", "over"))
        self.assertIn("up_bytes_day of up.example", v["line"])
        # two connections at once share the room: the second's lease is what the first's leaves
        cid1, v1 = self.open("down.example")
        cid2, v2 = self.open("down.example")
        self.assertEqual((v1["lease_down"], v2["lease_down"]), (1250, 1024))   # a share each
        self.d.net.close(cid1, 0, 1000, "closed")       # used 1000 of its 1250
        self.d.net.close(cid2, 0, 1024, "closed")
        c3, v3 = self.open("down.example")
        self.assertEqual(v3["lease_down"], 1024)
        self.d.net.close(c3, 0, 0, "closed")        # a quarter of the 2976 left, at least 1 KB
        # the next day starts again
        self.t[0] += 86400
        _, v = self.open("up.example")
        self.assertEqual(v["verdict"], "allowed", v)
        self.d.net.close(_, 0, 0, "closed")
        # conns_day: 3 a day
        opened = [_]
        for _ in range(2):
            c, v = self.open("up.example")
            opened.append(c)
        self.assertEqual(v["verdict"], "allowed")
        _, v = self.open("up.example")
        self.assertEqual(v["why"], "over")
        self.assertIn("conns_day", v["line"])
        for c in opened + [cid1, cid2]:
            self.d.net.close(c, 0, 0, "closed")
        # the limits block's own: 50000 up for every host together
        self.caps({"hosts": {"a.example": {}, "b.example": {}}, "limits": {"up_bytes_day": 3000}})
        ca, va = self.open("a.example")
        self.assertEqual(va.get("lease_up"), 1024, va)
        self.d.net.close(ca, 3000, 0, "closed")         # cut to its lease: 1024 used
        while True:
            c, v = self.open("a.example")
            if v["verdict"] != "allowed":
                break
            self.d.net.close(c, v["lease_up"], 0, "closed")
        self.assertEqual(self.d.net.today()["total"]["up"], 3000)
        _, vb = self.open("b.example")
        self.assertEqual(vb["why"], "over")
        self.assertIn("net.limits.up_bytes_day", vb["line"])

    def test_kind_port_and_rows(self):
        """AL2, AL4: a host on another port, an unlisted host: refused, rows. A kind but TLS isn't asked (plain HTTP
        isn't carried: the proxy refuses it itself, AL7)."""
        self.caps({"hosts": {"api.example.com": {}, "api.example.com:8443": {}, "plain.example:80": {}}})
        self.assertEqual(self.open("api.example.com", 8443)[1]["verdict"], "allowed")
        self.caps({"hosts": {"only443.example": {}, "api.example.com": {}, "api.example.com:8443": {},
                             "plain.example:80": {}}})
        self.assertEqual(self.open("only443.example", 8443)[1]["why"], "port")   # AL4: no port written is 443 only
        self.assertEqual(self.open("only443.example", 443)[1]["verdict"], "allowed")
        self.assertEqual(self.open("api.example.com", 9443)[1]["why"], "port")
        self.assertEqual(self.open("plain.example", 80, "tls")[1]["verdict"], "allowed")
        with self.assertRaises(ValueError):
            self.open("plain.example", 80, "http")
        self.assertEqual(self.open("other.example")[1]["why"], "not-listed")
        got = {(r["data"]["host"], r["data"]["port"], r["data"]["why"]) for r in rows(self.d, "net-refused")}
        self.assertEqual(got, {("api.example.com", 9443, "port"), ("only443.example", 8443, "port"),
                               ("other.example", 443, "not-listed")})

    def test_refused_after_open_keeps_rows_per_min(self):
        """AL30 (PREREG Amendment 1): a connection opened in one minute and refused after the daemon's yes in the next
        gives no row slot to the new minute, so that minute's rows stay within rows_per_min."""
        self.caps({"hosts": {"ok.example": {}}, "limits": {"rows_per_min": 2, "conns_per_min": 5000}})
        base = (int(self.t[0] // 60) + 1) * 60
        self.t[0] = base + 50
        early, v = self.open("ok.example")
        self.assertEqual(v["verdict"], "allowed")
        self.t[0] = base + 70                     # the next minute
        cids = [self.open("ok.example")[0] for _ in range(2)]
        self.d.net.close(early, 0, 0, "refused: sni-mismatch")
        cids.append(self.open("ok.example")[0])   # a third this minute: counted, not a row
        for c in cids:
            self.d.net.close(c, 1, 1, "closed")
        self.t[0] = base + 130
        self.d.net.tick()
        net = rows(self.d, "net")
        self.assertEqual(len(net), 2)
        self.assertEqual(sum(r["data"]["conns"] for r in rows(self.d, "net-count")), 1)

    def test_flood(self):
        """AL13: 5,000 unsigned names: at most 50 rows and a count; 2,000 allowed connections in a minute with
        rows_per_min 60: 60 net rows and net-count rows whose sums equal the rest; the rate and open limits refuse."""
        self.caps({"hosts": {"ok.example": {}}, "limits": {"rows_per_min": 60, "conns_per_min": 5000, "open_max": 4}})
        for i in range(5000):
            self.open("n%d.example" % i)
        self.assertLessEqual(len(rows(self.d, "net-refused")), 50)
        # in one minute, at most TRIED_NEW_PER_MIN new hosts enter the list (round 11 review, L1, L2)
        self.assertEqual(len(self.d.net.tried()["hosts"]), N.TRIED_NEW_PER_MIN)
        self.assertEqual(self.d.net.tried()["more"], 5000 - N.TRIED_NEW_PER_MIN)
        self.assertEqual(self.d.net.tried()["left_this_minute"], 5000 - N.TRIED_NEW_PER_MIN)
        self.t[0] += 60
        base = int(self.t[0] // 60) * 60
        self.t[0] = base + 1
        for i in range(2000):
            cid, v = self.open("ok.example")
            self.assertEqual(v["verdict"], "allowed", i)
            self.d.net.close(cid, 10, 20, "closed")
        self.t[0] = base + 61
        self.d.net.tick()
        net = rows(self.d, "net")
        counts = rows(self.d, "net-count")
        self.assertEqual(len(net), 60)
        self.assertEqual(len(net) + sum(r["data"]["conns"] for r in counts), 2000)
        self.assertEqual(sum(r["data"]["up"] for r in net + counts), 20000)
        self.assertEqual(sum(r["data"]["down"] for r in net + counts), 40000)
        # open_max 4: a fifth at once is refused
        for i in range(4):
            self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")
        self.assertEqual(self.open("ok.example")[1]["why"], "open-max")
        # the run (here the day) ends: the repeats are one refused-count row, with each unlisted host's count
        self.t[0] += 86400
        self.d.net.tick()
        rc = [r for r in rows(self.d, "refused-count") if r["data"].get("why") == "net"]
        self.assertEqual(len(rc), 1)
        self.assertGreater(rc[0]["data"]["count"], 4900)

    def test_rate(self):
        self.caps({"hosts": {"ok.example": {}}, "limits": {"conns_per_min": 3}})
        self.t[0] = int(self.t[0] // 60) * 60 + 1
        for _ in range(3):
            cid, v = self.open("ok.example")
            self.d.net.close(cid, 0, 0, "closed")
        self.assertEqual(self.open("ok.example")[1]["why"], "rate")
        self.t[0] += 60
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")

    def test_pause(self):
        """AL16: paused, a new connection is refused and an open one's renewal is refused (cut within its lease);
        lifted, connections go through again."""
        self.caps({"hosts": {"ok.example": {}}})
        cid, v = self.open("ok.example")
        self.assertEqual(v["verdict"], "allowed")
        self.d.pause(by="the owner", surface="local page", reason="a test pause")
        self.assertEqual(self.open("ok.example")[1]["why"], "paused")
        self.assertEqual(self.d.net.more(cid, 1, 1)["why"], "paused")
        lv = self.d.lift_view()
        self.d.approve(lv["decision_hash"], self.rig.assert_on(lv["decision_hash"]), "local page")
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")
        self.assertEqual(self.d.net.more(cid, 2, 2)["verdict"], "allowed")

    def test_restart_and_lease_expiry(self):
        """AL12 (the daemon's half): connections of an earlier start are closed, whole lease counted."""
        self.caps({"hosts": {"ok.example": {"up_bytes_day": 3 << 20}}})
        cid, v = self.open("ok.example")
        m = self.d.net.more(cid, 100, 100)
        self.d.net.hello("b1")
        net = rows(self.d, "net")
        self.assertEqual(net[-1]["data"]["ended"], "cut: egress restarted")
        self.assertEqual(net[-1]["data"]["up"], m["lease_up"])      # the whole lease, counted as used
        self.assertEqual(self.d.net.today()["used"]["ok.example"]["up"], m["lease_up"])
        # a lease that runs out with no word from the proxy (round 4 review, M1, the daemon's backstop): closed here,
        # its whole lease counted, its ending row saying so, its open_max slot freed, no more still_open rows; a close
        # that comes later is one net-late-close row, and changes no count
        self.caps({"hosts": {"ok.example": {"up_bytes_day": 3 << 20}}, "limits": {"open_max": 1}})
        cid2 = os.urandom(8).hex()
        self.d.net.open(cid2, "ok.example", 443, "tls", "b1")
        m2 = self.d.net.more(cid2, 50, 60)
        self.t[0] += 400
        self.d.net.tick()
        r = rows(self.d, "net")[-1]["data"]
        self.assertEqual((r["cid"], r["ended"], r["lease_ran_out"]),
                         (cid2, "cut: lease ran out with no word from the proxy", 1))
        self.assertEqual(r["up"], m2["lease_up"])                          # the whole lease, counted
        used = self.d.net.today()["used"]["ok.example"]["up"]
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")  # its slot is free
        self.assertEqual(self.d.net.more(cid2, 70, 80)["why"], "lease-ran-out")
        n = len(rows(self.d, "net"))
        self.assertTrue(self.d.net.close(cid2, 70, 80, "cut: lease-ran-out", measured=True)["late"])
        late = rows(self.d, "net-late-close")
        self.assertEqual(len(late), 1)
        self.assertEqual((late[0]["data"]["cid"], late[0]["data"]["up"], late[0]["data"]["late"]), (cid2, 70, 1))
        self.assertEqual(len(rows(self.d, "net")), n)                       # no second ending row
        # a refund only (round 5 review, M1): the whole lease charged comes down to what the proxy says moved
        self.assertEqual(self.d.net.today()["used"]["ok.example"]["up"], used - (m2["lease_up"] - 70))
        self.assertTrue(self.d.net.close(cid2, 70, 80, "closed").get("repeat"))   # once only: taken, nothing written
        self.assertEqual(len(rows(self.d, "net-late-close")), 1)
        self.assertEqual(rows(self.d, "net-orphan-close"), [])
        for _ in range(2):
            self.t[0] += 3601
            self.d.net.tick()
        self.assertFalse([x for x in rows(self.d, "net") if x["data"]["cid"] == cid2 and x["data"].get("still_open")])

    def test_the_daemons_own_downtime_isnt_the_proxys_silence(self):
        """AL16 as amended (PREREG Amendment 5; round 5 review, M1, its outage): a connection moves 2,000 up and
        5,000 down; the daemon is down 240 s (past a lease, past the backstop's 150 s); a new daemon on the same state
        ticks, then the proxy says hello and sends its kept close: an ordinary close (cut: daemon) with the real
        bytes, no backstop row, and today's counts are the real bytes."""
        self.caps({"hosts": {"ok.example": {}}})
        cid = os.urandom(8).hex()
        self.d.net.open(cid, "ok.example", 443, "tls", "boot1")
        self.t[0] += 20
        self.d.net.more(cid, 2000, 5000)
        self.d.k.flush()
        self.d._stop = True
        self.t[0] += 240
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.d.net.tick()
        self.t[0] += 3
        self.d.net.hello("boot1")
        self.assertTrue(self.d.net.close(cid, 2000, 5000, "cut: daemon", "127.0.0.1")["ok"])
        mine = [r["data"] for r in rows(self.d, "net") if r["data"]["cid"] == cid]
        self.assertEqual([(r["ended"], r["up"], r["down"]) for r in mine], [("cut: daemon", 2000, 5000)])
        self.assertFalse(rows(self.d, "net-late-close"))
        used = self.d.net.today()["used"]["ok.example"]
        self.assertEqual((used["up"], used["down"]), (2000, 5000))
        # the grace from the start runs out with no word: then, and only then, the backstop
        cid2 = os.urandom(8).hex()
        self.d.net.open(cid2, "ok.example", 443, "tls", "boot1")
        self.d.k.flush()
        self.d._stop = True
        self.t[0] += 1000
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.t[0] += N.EXPIRE_S - 1
        self.d.net.tick()
        self.assertFalse([r for r in rows(self.d, "net") if r["data"]["cid"] == cid2])
        self.t[0] += 2
        self.d.net.tick()
        self.assertEqual([r["data"]["ended"] for r in rows(self.d, "net") if r["data"]["cid"] == cid2],
                         ["cut: lease ran out with no word from the proxy"])

    def test_a_late_close_refunds(self):
        """AL16 as amended (PREREG Amendment 5): a proxy that comes back after the grace: the backstop counted the
        whole lease; the late close brings today's counts down to what the proxy says moved (never up, never below
        what it had said before), and the one net-late-close row has the counted and corrected figures."""
        self.caps({"hosts": {"ok.example": {}}})
        cid = os.urandom(8).hex()
        v = self.d.net.open(cid, "ok.example", 443, "tls", "boot1")
        self.d.net.more(cid, 100, 200)
        self.t[0] += 400
        self.d.net.tick()
        used = self.d.net.today()["used"]["ok.example"]
        self.assertGreater(used["up"], 100)                     # the whole lease, counted
        counted = (used["up"], used["down"])
        r = self.d.net.close(cid, 3000, 4000, "cut: daemon", measured=True)
        self.assertTrue(r["late"])
        used = self.d.net.today()["used"]["ok.example"]
        self.assertEqual((used["up"], used["down"]), (3000, 4000))
        late = rows(self.d, "net-late-close")[-1]["data"]
        self.assertEqual((late["counted_up"], late["counted_down"]), counted)
        self.assertEqual((late["corrected_up"], late["corrected_down"]), (3000, 4000))
        self.assertEqual(len([x for x in rows(self.d, "net") if x["data"]["cid"] == cid]), 1)
        self.assertTrue(self.d.net.close(cid, 1, 1, "closed").get("repeat"))       # once only: nothing written
        self.assertEqual(rows(self.d, "net-orphan-close"), [])
        # never raised: a late close saying more than was charged changes nothing up
        cid2 = os.urandom(8).hex()
        self.d.net.open(cid2, "ok.example", 443, "tls", "boot1")
        self.d.net.more(cid2, 50, 60)
        self.t[0] += 400
        self.d.net.tick()
        before = dict(self.d.net.today()["used"]["ok.example"])
        self.d.net.close(cid2, 10 ** 12, 10 ** 12, "closed", measured=True)
        after = self.d.net.today()["used"]["ok.example"]
        self.assertEqual((after["up"], after["down"]), (before["up"], before["down"]))

    def test_a_refund_follows_measured_counts_only(self):
        """AL16 (PREREG Amendment 6; round 6 review, L1, its probe): after the backstop, a late fault's close with the
        proxy's measured counts refunds down to them; one that can't vouch for its counts (no measured) refunds
        nothing and says so; on time, a fault's measured counts count, an unmeasured one counts the whole lease."""
        self.caps({"hosts": {"ok.example": {}}})
        cid = os.urandom(8).hex()
        self.d.net.open(cid, "ok.example", 443, "tls", "b0")
        self.d.net.more(cid, 1000, 2000)
        self.t[0] += 400
        self.d.net.tick()
        self.d.net.close(cid, 5000, 7000, "error: keyerror", measured=True)
        used = self.d.net.today()["used"]["ok.example"]
        self.assertEqual((used["up"], used["down"]), (5000, 7000))
        cid2 = os.urandom(8).hex()
        self.d.net.open(cid2, "ok.example", 443, "tls", "b0")
        self.d.net.more(cid2, 1000, 2000)
        self.t[0] += 400
        self.d.net.tick()
        before = dict(self.d.net.today()["used"]["ok.example"])
        self.d.net.close(cid2, 0, 0, "error: keyerror")                # counts it can't vouch for
        after = self.d.net.today()["used"]["ok.example"]
        self.assertEqual((after["up"], after["down"]), (before["up"], before["down"]))
        late = rows(self.d, "net-late-close")[-1]["data"]
        self.assertEqual(late["counts"], "unknown")
        self.assertNotIn("refunded_up", late)
        # on time
        cid3 = os.urandom(8).hex()
        v3 = self.d.net.open(cid3, "ok.example", 443, "tls", "b0")
        u0 = self.d.net.today()["used"]["ok.example"]["up"]
        self.d.net.close(cid3, 300, 400, "error: valueerror", measured=True)
        self.assertEqual(self.d.net.today()["used"]["ok.example"]["up"], u0 + 300)
        cid4 = os.urandom(8).hex()
        v4 = self.d.net.open(cid4, "ok.example", 443, "tls", "b0")
        self.d.net.close(cid4, 300, 400, "error: valueerror")
        self.assertEqual(self.d.net.today()["used"]["ok.example"]["up"], u0 + 300 + v4["lease_up"])

    def test_a_late_refusal_is_a_refusal(self):
        """AL16 (PREREG Amendment 6; round 6 review, L2): a connection the proxy refused after the daemon's yes, its
        close late: a net-refused row (sni-mismatch) that --from-record sees, its lease refunded to nothing."""
        self.caps({"hosts": {"ok.example": {}}})
        cid = os.urandom(8).hex()
        self.d.net.open(cid, "ok.example", 443, "tls", "b0")
        u0 = self.d.net.today()["used"].get("ok.example", {}).get("up", 0)
        self.t[0] += 400
        self.d.net.tick()
        self.assertGreater(self.d.net.today()["used"]["ok.example"]["up"], u0)
        self.assertTrue(self.d.net.close(cid, 0, 0, "refused: sni-mismatch", measured=True)["late"])
        self.assertEqual(self.d.net.today()["used"]["ok.example"]["up"], u0)
        self.assertTrue([r for r in rows(self.d, "net-refused") if r["data"].get("why") == "sni-mismatch"])
        late = rows(self.d, "net-late-close")[-1]["data"]
        self.assertEqual(late["refused"], "sni-mismatch")
        rec = self.d.net_record_hosts()
        self.assertIn("ok.example", [x["host"] for x in rec["left"]] + [x["host"] for x in rec["add"]])

    def test_the_cap_is_on_what_is_signed(self):
        """AL18 (PREREG Amendment 6; round 6 review, L3): 257 planted lines and the owner's ticked host: the decision
        opens for the owner's line, every line is kept for the page, and a note says a list signs 256 at most."""
        planted = ["p%03d.planted.example" % i for i in range(257)]
        v = self.d.net_change(planted + ["owner.example"], keep=True, ticked=["owner.example"],
                              typed=["owner.example"])
        self.assertIn("decision_hash", v)
        self.assertEqual(sorted(json.loads(v["content"])["net"]["hosts"]), ["owner.example"])
        self.assertTrue(any("signs 256 lines at most" in x for x in v["notes"]))
        p = self.d.net_pending()
        self.assertEqual(len(p["add"]), 258)
        self.assertEqual(p["add"][0], "owner.example")                    # typed and ticked first
        self.assertTrue(any("256" in x for x in p["notes"]))

    def test_an_unreadable_state_fails_closed(self):
        """Round 6 review, note 1: a net.json that can't be read refuses every connection (state-unreadable, a row),
        is never written over, and is said on the list's warnings, until the owner moves it aside."""
        self.caps({"hosts": {"ok.example": {}}})
        path = self.d.net.path
        self.d._stop = True
        with open(path, "w") as f:
            f.write("{not json")
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        v = self.d.net.open(os.urandom(8).hex(), "ok.example", 443, "tls", "b0")
        self.assertEqual((v["verdict"], v["why"]), ("refused", "state-unreadable"))
        self.assertTrue([r for r in rows(self.d, "net-refused") if r["data"].get("why") == "state-unreadable"])
        with open(path) as f:
            self.assertEqual(f.read(), "{not json")
        self.assertTrue(any("can't be read" in w for w in self.d.net_view()["warnings"]))
        os.rename(path, path + ".aside")
        self.d._stop = True
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")

    def broken(self):
        """The daemon started again with its net.json unreadable."""
        path = self.d.net.path
        self.d.k.flush()
        self.d._stop = True
        with open(path, "w") as f:
            f.write("{not json")
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.assertTrue(self.d.net.broken)
        return path

    def flood(self):
        """The review's probe (round 7, L2): 80 hosts 5 times each, and the signed host 100 times: 500 refusals."""
        for i in range(80):
            for _ in range(5):
                self.d.net.open(os.urandom(8).hex(), "h%d.example" % i, 443, "tls", "b0")
        for _ in range(100):
            self.d.net.open(os.urandom(8).hex(), "ok.example", 443, "tls", "b0")

    def test_refusals_while_unreadable_are_counted(self):
        """Round 7 review, L2: with the state unreadable, every refusal is counted in memory (by reason, the first 50
        hosts, the hosts past them, the repeats), shown on the page and in status, and the totals are one row when
        the state is mended; the counts then go on from the mended file, with no row saying they started again."""
        self.caps({"hosts": {"ok.example": {}}})
        path = self.broken()
        self.flood()
        u = self.d.net.unreadable()
        self.assertEqual((u["refusals"], u["rows"], u["repeats"], u["beyond"], u["hosts_beyond"]),
                         (500, 50, 200, 250, 31))
        self.assertEqual(u["by_why"], {"state-unreadable": 500})
        self.assertEqual(len(u["hosts"]), 50)
        self.assertEqual(len(rows(self.d, "net-refused")), 50)
        for view in (self.d.net_view(), self.d.today()["net"]):
            line = [w for w in view["warnings"] if "can't be read" in w]
            self.assertTrue(line and "500 refused (50 rows, 200 repeats, 250 past the 50 rows; 31 hosts past" in line[0],
                            view["warnings"])
        self.assertEqual(self.d.net_view()["unreadable"]["refusals"], 500)
        self.t[0] += 2 * 86400
        for _ in range(3):
            self.d.net.tick()
            self.t[0] += 60
        self.assertEqual(rows(self.d, "net-unreadable"), [])       # nothing yet: the file is still unreadable
        with open(path, "w") as f:
            json.dump({}, f)                                          # mended (here, by hand, to an empty state)
        self.d.net.tick()
        self.assertFalse(self.d.net.broken)
        [r] = rows(self.d, "net-unreadable")
        d = r["data"]
        self.assertEqual((d["refusals"], d["rows"], d["repeats"], d["beyond"], d["hosts_beyond"], d["ended"]),
                         (500, 50, 200, 250, 31, "mended"))
        on_record = len(rows(self.d, "net-refused")) + d["repeats"] + d["beyond"]
        self.assertEqual(on_record, 500)                                 # every refusal on the record
        self.assertEqual(rows(self.d, "net-counts-restarted"), [])
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")

    def test_reset_state(self):
        """Round 7 review, L2 and N4: the owner's reset keeps the unreadable file beside it, writes the spell's totals,
        and a row saying the counts started again; refused while the state can be read."""
        self.caps({"hosts": {"ok.example": {}}})
        with self.assertRaises(core.Refused):
            self.d.net_reset_state()
        path = self.broken()
        self.open("ok.example")
        out = self.d.net_reset_state()
        self.assertTrue(out["kept"].startswith("net.json.unreadable-"))
        with open(os.path.join(os.path.dirname(path), out["kept"])) as f:
            self.assertEqual(f.read(), "{not json")
        [r] = rows(self.d, "net-unreadable")
        self.assertEqual((r["data"]["refusals"], r["data"]["ended"]), (1, "reset by the owner"))
        [r] = rows(self.d, "net-counts-restarted")
        self.assertIn("the owner reset the allowlist's state", r["data"]["why"])
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")
        with open(path) as f:
            json.load(f)                                                 # written again, readable

    def test_moved_aside_and_stopped(self):
        """Round 7 review, L2 and N4: moved aside while the daemon runs, the next tick takes up a fresh state, with
        the totals and a row saying the counts started again; a daemon stopped while the state is unreadable writes
        its totals first."""
        self.caps({"hosts": {"ok.example": {}}})
        path = self.broken()
        self.open("ok.example")
        self.open("ok.example")
        self.d.net.stopping()
        [r] = rows(self.d, "net-unreadable")
        self.assertEqual((r["data"]["refusals"], r["data"]["repeats"]), (2, 1))
        self.assertIn("the daemon stopped", r["data"]["ended"])
        self.open("ok.example")
        os.rename(path, path + ".aside")
        self.d.net.tick()
        got = rows(self.d, "net-unreadable")
        self.assertEqual([(x["data"]["refusals"], x["data"]["ended"]) for x in got],
                         [(2, "the daemon stopped, the state still unreadable"), (1, "moved aside")])
        [r] = rows(self.d, "net-counts-restarted")
        self.assertIn("moved aside", r["data"]["why"])
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")

    def test_a_close_while_unreadable_is_kept(self):
        """Round 7 review, L2: a close or the proxy's hello while the state is unreadable is answered "retry later",
        so the proxy keeps it; once the state is back, the close is taken."""
        self.caps({"hosts": {"ok.example": {}}})
        cid, v = self.open("ok.example")
        self.assertEqual(v["verdict"], "allowed")
        with open(self.d.net.path) as f:
            good = f.read()
        path = self.broken()
        self.assertEqual(self.d.net.close(cid, 10, 20, "closed", measured=True),
                         {"ok": False, "retry": True, "why": "state-unreadable"})
        self.assertTrue(self.d.net.hello("b1").get("retry"))
        with open(path + ".bad", "w"):
            pass
        os.replace(path + ".bad", path)                                  # an empty file: still unreadable
        self.d.net.tick()
        self.assertTrue(self.d.net.broken)
        with open(path, "w") as f:
            f.write(good)                                                # mended: the connection still open
        self.d.net.tick()
        self.assertEqual(self.d.net.close(cid, 10, 20, "closed", measured=True), {"ok": True})
        self.d.net.tick()
        self.t[0] += 120
        self.d.net.tick()                                                # the minute's counts written
        got = [r["data"] for r in rows(self.d, "net", "net-count") if r["data"].get("cid", cid) == cid]
        self.assertTrue(got and got[-1]["up"] == 10 and got[-1]["down"] == 20, got)

    def test_the_race_with_the_state_coming_back(self):
        """Round 8 review, L5, its forced interleaving: the state comes back (here, the owner's reset) between the
        look at it and the counting: a state-unreadable refusal, an ordinary row, never an exception (a 500)."""
        self.caps({"hosts": {"ok.example": {}}})
        self.broken()
        net = self.d.net
        real = net._broken_refusal

        def interleaved(*a, **k):
            net.reset_state()
            return real(*a, **k)
        net._broken_refusal = interleaved
        v = net.open("ab" * 8, "x.example", 443, "tls", "cd" * 8)
        self.assertEqual((v["verdict"], v["why"]), ("refused", "state-unreadable"))
        self.assertNotIn("None", v["line"])
        self.assertFalse(net.broken)
        self.assertTrue([r for r in rows(self.d, "net-refused") if r["data"] == {
            "host": "x.example", "port": 443, "why": "state-unreadable"}])
        net._broken_refusal = real
        self.assertEqual(self.open("ok.example")[1]["verdict"], "allowed")

    def test_a_connection_open_at_a_reset_still_ends_on_the_record(self):
        """Round 8 review, L6: a connection open when the state goes unreadable is cut (its renewal refused) and its
        close kept by the proxy; after the owner's reset, the close comes to a state that never knew it: one
        net-orphan-close row with what the proxy measured, counted into today, and the restart row says how many
        connections were open. Told again, it is taken and nothing is written twice."""
        self.caps({"hosts": {"ok.example": {}}})
        cid, v = self.open("ok.example")
        self.assertEqual(v["verdict"], "allowed")
        self.broken()
        self.assertEqual(self.d.net.more(cid, 100, 200)["why"], "state-unreadable")
        self.assertTrue(self.d.net.close(cid, 300, 400, "cut: state-unreadable", ip="127.0.0.1", measured=True,
                                         host="ok.example", port=443).get("retry"))
        self.d.net_reset_state()
        [r] = rows(self.d, "net-counts-restarted")
        self.assertEqual(r["data"]["open_at_reset"], 1)
        self.assertEqual(self.d.net.close(cid, 300, 400, "cut: state-unreadable", ip="127.0.0.1", measured=True,
                                          host="ok.example", port=443), {"ok": True, "orphan": True})
        [o] = rows(self.d, "net-orphan-close")
        self.assertEqual((o["data"]["cid"], o["data"]["host"], o["data"]["up"], o["data"]["down"], o["data"]["ended"]),
                         (cid, "ok.example", 300, 400, "cut: state-unreadable"))
        t = self.d.net.today()
        self.assertEqual((t["total"]["up"], t["total"]["down"]), (300, 400))
        self.assertEqual((t["used"]["ok.example"]["up"], t["used"]["ok.example"]["down"]), (300, 400))
        self.assertTrue(self.d.net.close(cid, 300, 400, "closed", measured=True).get("repeat"))
        self.assertEqual(len(rows(self.d, "net-orphan-close")), 1)
        self.assertEqual(self.d.net.close("zz", 1, 1, "closed", measured=True), {"ok": False})   # not a connection id

    def sign_add(self, add=(), remove=()):
        v = self.d.net_change(list(add), list(remove))
        self.d.k.record(v["decision_hash"], K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(v["decision_hash"])),
                        "local page")

    def test_refused_hosts_on_the_page(self):
        """AL37 (PREREG Amendment 9; the owner's decision of 20 Dec): a host refused as unlisted is on the list, most
        recent first, with its count and last time, unticked; one that can't be signed says why and takes no tick;
        the owner's tick is kept by the daemon; signed, it leaves the list; removed and refused again, it comes back
        unticked, counted from then. Refusals for other reasons aren't listed."""
        self.caps({"hosts": {"ok.example": {}}})
        for _ in range(40):
            self.open("one.example")
        self.t[0] += 60
        self.open("db.internal")
        self.open("ok.example", port=8443)                          # on the list on another port: listed
        self.d.net.refuse("paused.example", 443, "paused")          # refused for a pause: not listed
        v = self.d.net_view()
        hosts = [h["host"] for h in v["tried"]["hosts"]]
        self.assertEqual(hosts, ["ok.example:8443", "db.internal", "one.example"])
        one = v["tried"]["hosts"][2]
        self.assertEqual((one["count"], one.get("cant")), (40, None))
        self.assertIn("private network", v["tried"]["hosts"][1]["cant"])
        self.assertEqual(v["ticked"], {"add": [], "remove": []})       # nothing starts ticked
        with self.assertRaises(core.Refused):
            self.d.net_tick("db.internal", True)                       # can't be signed: no tick
        with self.assertRaises(core.Refused):
            self.d.net_tick("never-refused.example", True)
        self.assertEqual(self.d.net_tick("one.example", True)["ticked"]["add"], ["one.example"])
        self.assertEqual(self.d.net_view()["ticked"]["add"], ["one.example"])
        self.assertEqual(self.d.today()["net"]["tried"], 3)
        # signed: off the list, and the tick with it
        self.sign_add(["one.example"])
        v = self.d.net_view()
        self.assertNotIn("one.example", [h["host"] for h in v["tried"]["hosts"]])
        self.assertEqual(v["ticked"]["add"], [])
        # removed, then refused again as unlisted: back, unticked, counted from then
        self.sign_add(remove=["one.example"])
        self.d.net.tick()
        self.assertNotIn("one.example", [h["host"] for h in self.d.net_view()["tried"]["hosts"]])
        self.t[0] += 60
        self.open("one.example")
        v = self.d.net_view()
        self.assertEqual((v["tried"]["hosts"][0]["host"], v["tried"]["hosts"][0]["count"]), ("one.example", 1))
        self.assertEqual(v["ticked"]["add"], [])

    def test_a_flood_keeps_the_owners_tick(self):
        """AL37: a flood of 5,000 refused hosts: the list keeps the 200 most recent and says how many were dropped,
        a host the owner ticked before the flood stays (and ticked), and the view stays quick."""
        import time as _time
        self.caps({"hosts": {"ok.example": {}}})
        self.open("mine.example")
        self.d.net_tick("mine.example", True)
        for i in range(5000):
            self.t[0] += 1.0                                         # a new host a second, 83 minutes
            self.open("flood%d.example" % i)
        start = _time.monotonic()
        v = self.d.net_view()
        took = _time.monotonic() - start
        hosts = [h["host"] for h in v["tried"]["hosts"]]
        self.assertEqual(len(hosts), N.TRIED_MAX)
        self.assertIn("mine.example", hosts)
        self.assertGreater(v["tried"]["more"], 5000 - 84 * N.TRIED_NEW_PER_MIN)
        self.assertEqual(v["ticked"]["add"], ["mine.example"])
        self.assertLess(took, 0.5)

    def test_a_tick_never_outlives_its_change(self):
        """AL37 as amended (PREREG Amendment 10; round 9 review, M1, its command-line route): a host typed (allowlist
        add: ticked), signed by the command line's approval with no view read, removed the same way, then refused
        again: back unticked, and not among the lines one signature would add."""
        self.caps({"hosts": {"ok.example": {}}})
        sign = lambda v: self.d.k.record(v["decision_hash"], K.webauthn_approval(
            self.rig.mac_key, self.rig.assert_on(v["decision_hash"])), "cli")
        v = self.d.net_change(["x.example"], [], {"x.example": {}}, keep=True,
                              sources={"x.example": ["the command line"]}, typed=["x.example"])
        self.assertEqual(self.d.S["net_ticked"]["add"], ["x.example"])
        sign(v)
        self.assertEqual(self.d.S["net_ticked"]["add"], [])          # cleared as the change was recorded
        self.t[0] += 60
        v = self.d.net_change([], ["x.example"], {}, keep=True, sources={"x.example": ["the command line"]}, typed=[])
        sign(v)
        self.t[0] += 60
        self.open("x.example")
        view = self.d.net_view()
        self.assertIn("x.example", [h["host"] for h in view["tried"]["hosts"]])
        self.assertEqual(view["ticked"], {"add": [], "remove": []})
        # a removal ticked by hand, then recorded: its tick goes too
        self.sign_add(["y.example"])
        self.d.net_change([], ["y.example"], {}, keep=True, sources={}, typed=[])
        self.d.net_tick("y.example", True, "remove")
        tk = self.d.net_view()["ticked"]
        v = self.d.net_change(tk["add"], tk["remove"])
        sign(v)
        self.assertEqual(self.d.S["net_ticked"], {"add": [], "remove": []})

    def flood_needed(self, rate, every, first_at, span):
        """A flood of RATE new hosts a second for SPAN seconds; needed.example refused every EVERY seconds from
        FIRST_AT; returns the share of 15-second samples, from the list's filling and the host's first listing on, in
        which it is listed, and when it was first listed."""
        t0, i, nxt = self.t[0], 0, self.t[0] + first_at
        samples = listed = 0
        first, nsample = None, t0 + N.TRIED_MAX / N.TRIED_NEW_PER_MIN * 60
        while self.t[0] < t0 + span:
            self.t[0] += 1.0 / rate
            self.open("junk%d.example" % i)
            i += 1
            if self.t[0] >= nxt:
                self.open("needed.example")
                nxt += every
            if self.t[0] >= nsample:
                on = "needed.example" in self.d.net.s["tried"]
                if on and first is None:
                    first = self.t[0] - t0
                if first is not None:                                # from its first listing on
                    samples += 1
                    listed += on
                nsample += 15
        return (listed / samples if samples else 0.0), first

    def test_what_the_list_holds_against_a_flood(self):
        """AL37 as amended (PREREG Amendment 12; round 11 review, L1, L2): at most 10 new hosts a minute enter. A host
        listed before a flood of 4 new hosts a second and refused every minute stays listed throughout; against an
        agent adding 10 new hosts a minute, a host first refused once the list is full, mid-minute, and then every
        minute, is listed within a minute and stays."""
        self.caps({"hosts": {"ok.example": {}}})
        share, first = self.flood_needed(4.0, 60, 0.5, 1800)
        self.assertEqual(share, 1.0)
        self.t[0] += 7200                                            # the flood's lines all decayed: a fresh start
        self.d.net.s["tried"] = {}
        self.d.net.s.pop("tried_admit", None)
        t0 = self.t[0]
        share, first = self.flood_needed(10 / 60, 60, 1537.3, 3000)
        self.assertIsNotNone(first)
        self.assertLess(first - 1537.3, 60)
        self.assertEqual(share, 1.0)
        self.assertIn("needed.example", self.d.net.s["tried"])

    def test_a_ticked_line_stays_through_a_flood(self):
        """AL37: a line the owner ticks is never pushed out, however long the flood."""
        self.caps({"hosts": {"ok.example": {}}})
        self.open("mine.example")
        self.d.net_tick("mine.example", True)
        for i in range(3 * N.TRIED_MAX):
            self.t[0] += 1.0
            self.open("junk%d.example" % i)
        self.assertIn("mine.example", {h["host"] for h in self.d.net.tried()["hosts"]})
        self.assertEqual(self.d.net_view()["ticked"]["add"], ["mine.example"])

    def test_a_signed_proposed_line_isnt_proposed_again(self):
        """Round 10 review, L2, its probe: an import proposes x and y; x is ticked and signed, y waits; x is removed
        later: it doesn't come back under Needs you; refused again, it is only on the refused list, unticked."""
        self.caps({"hosts": {"ok.example": {}}})
        self.d.net_change(["x.example", "y.example"], [], {}, keep=True,
                          sources={"x.example": ["import"], "y.example": ["import"]}, typed=[], ticked=[])
        self.d.net_tick("x.example", True)
        tk = self.d.net_view()["ticked"]
        self.sign_add(tk["add"], tk["remove"])
        self.assertEqual(self.d.S["net_pending"]["add"], ["y.example"])   # gone from the kept proposal itself
        self.t[0] += 3600
        self.sign_add(remove=["x.example"])
        self.assertEqual(self.d.net_pending()["add"], ["y.example"])
        self.open("x.example")
        v = self.d.net_view()
        self.assertEqual(v["pending"]["add"], ["y.example"])
        self.assertIn("x.example", [h["host"] for h in v["tried"]["hosts"]])
        self.assertEqual(v["ticked"]["add"], [])

    def test_a_new_proposal_joins_the_waiting_one(self):
        """Round 10 review, L3, its probe: lines left waiting after a partial signature stay when the owner next runs
        allowlist add; the proposal says they stay with the new line."""
        self.caps({"hosts": {"ok.example": {}}})
        self.d.net_change(["a.example", "b.example", "c.example"], [], {}, keep=True,
                          sources={k: ["import"] for k in ("a.example", "b.example", "c.example")}, typed=[], ticked=[])
        self.d.net_tick("a.example", True)
        tk = self.d.net_view()["ticked"]
        self.sign_add(tk["add"], tk["remove"])
        out = self.d.net_change(["z.example"], [], {"z.example": {}}, keep=True,
                                sources={"z.example": ["the command line: allowlist add"]}, typed=["z.example"])
        p = self.d.net_pending()
        self.assertEqual(p["add"], ["z.example", "b.example", "c.example"])
        self.assertEqual(p["sources"]["b.example"], ["import"])
        self.assertIn("2 lines already waiting stay with these", p["notes"])
        self.assertEqual(out["pending_dropped"], [])
        self.assertEqual(self.d.net_view()["ticked"]["add"], ["z.example"])

    def test_two_ticks_at_once_both_stay(self):
        """Round 10 review, L4, its forced interleaving: two ticks at once both stay."""
        import threading
        self.caps({"hosts": {"ok.example": {}}})
        self.open("one.example")
        self.open("two.example")
        real = self.d.net_ticked
        gate = threading.Barrier(2)

        def slow(*a, **k):
            out = real(*a, **k)
            try:
                gate.wait(timeout=2)
            except threading.BrokenBarrierError:
                pass
            return out
        self.d.net_ticked = slow
        ts = [threading.Thread(target=self.d.net_tick, args=(h, True)) for h in ("one.example", "two.example")]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.d.net_ticked = real
        self.assertEqual(sorted(self.d.net_view()["ticked"]["add"]), ["one.example", "two.example"])

    def test_signing_leaves_a_pending_change_alone(self):
        """Round 9 review, L3, its probe: a removal proposed from the command line (unticked), then a refused host
        ticked and signed: the removal stays pending, unsigned; ticked together, both go in one decision."""
        self.caps({"hosts": {"ok.example": {}, "bad.example": {}}})
        self.d.net_change([], ["bad.example"], {}, keep=True, sources={"bad.example": ["the command line"]}, typed=[])
        self.open("needed.example")
        self.d.net_tick("needed.example", True)
        tk = self.d.net_view()["ticked"]
        self.assertEqual(tk, {"add": ["needed.example"], "remove": []})
        self.sign_add(tk["add"], tk["remove"])
        self.assertEqual(sorted(self.d.net_view()["net"]["hosts"]), ["bad.example", "needed.example", "ok.example"])
        self.assertEqual(self.d.net_pending()["remove"], ["bad.example"])  # still waiting, unsigned
        self.open("also.example")
        self.d.net_tick("also.example", True)
        self.d.net_tick("bad.example", True, "remove")
        tk = self.d.net_view()["ticked"]
        self.assertEqual(tk, {"add": ["also.example"], "remove": ["bad.example"]})
        self.sign_add(tk["add"], tk["remove"])
        self.assertEqual(sorted(self.d.net_view()["net"]["hosts"]), ["also.example", "needed.example", "ok.example"])
        self.assertIsNone(self.d.net_pending())                      # every line of it signed: gone by itself

    def add_typed(self, host, fields):
        return self.d.net_change([host], [], {host: fields}, keep=True,
                                 sources={host: ["the command line: allowlist add"]}, typed=[host])

    def imp(self, hosts, src="scan: /home/agent/code/app.py:12"):
        return self.d.net_change(hosts, [], {h: {} for h in hosts}, keep=True, sources={h: [src] for h in hosts},
                                 origins={h: [src] for h in hosts}, typed=[], ticked=[])

    def test_a_merge_never_changes_a_waiting_line(self):
        """AL37 as amended (PREREG Amendment 12; round 11 review, M1, its probe): allowlist add with limits and ask,
        then an import naming the same host: the waiting line keeps its fields, source, typed mark and tick, and the
        import says it was left as it was; the page's change signs the line as it waits. Only the owner's typing
        replaces it, and then it is unticked."""
        self.caps({"hosts": {"ok.example": {}}})
        self.add_typed("api.data.example", {"up_bytes_day": 1000, "ask": 1})
        out = self.imp(["api.data.example", "cdn.other.example"])
        self.assertIn("api.data.example is waiting already with other settings; left as it was", out["notes"])
        v = self.d.net_view()
        p = v["pending"]
        self.assertEqual(p["fields"]["api.data.example"], {"up_bytes_day": 1000, "ask": 1})
        self.assertEqual(p["sources"]["api.data.example"], ["the command line: allowlist add"])
        self.assertIn("api.data.example", p["typed"])
        self.assertEqual(v["ticked"]["add"], ["api.data.example"])
        self.assertIn("api.data.example is waiting already with other settings; left as it was", p["notes"])
        t = v["ticked"]
        d = self.d.net_change(t["add"], t["remove"], {k: p["fields"].get(k) or {} for k in t["add"]})
        self.assertEqual(json.loads(d["content"])["net"]["hosts"]["api.data.example"], {"up_bytes_day": 1000, "ask": 1})
        # an import that ticks the waiting line (--tick), sent as the command line sends it (round 12 review, M1):
        # ticked as it waits, its settings, source and typed mark unchanged, and its decision signs it so
        d = self.cli_propose(["api.data.example"], {"api.data.example": {}}, ["api.data.example"],
                             src="scan: /home/agent/list.txt:1")
        self.assertEqual(json.loads(d["content"])["net"]["hosts"]["api.data.example"], {"up_bytes_day": 1000, "ask": 1})
        self.assertIn('api.data.example is waiting already with other settings; left as it was, and ticked as it '
                      'waits: {"ask": 1, "up_bytes_day": 1000}', d["notes"])
        v = self.d.net_view()
        self.assertEqual(v["pending"]["fields"]["api.data.example"], {"up_bytes_day": 1000, "ask": 1})
        self.assertEqual(v["pending"]["sources"]["api.data.example"], ["the command line: allowlist add"])
        self.assertIn("api.data.example", v["pending"]["typed"])
        self.assertEqual(v["ticked"]["add"], ["api.data.example"])
        # the owner's own typing with other settings replaces the line, unticked on the page
        out = self.add_typed("api.data.example", {"up_bytes_day": 5})
        self.assertTrue(any("replaced by the settings you typed, which this command's decision signs; its tick on "
                            "the page was taken off" in x for x in out["notes"]))
        self.assertEqual(json.loads(out["content"])["net"]["hosts"]["api.data.example"], {"up_bytes_day": 5})
        v = self.d.net_view()
        self.assertEqual(v["pending"]["fields"]["api.data.example"], {"up_bytes_day": 5})
        self.assertNotIn("api.data.example", v["ticked"]["add"])

    def cli_propose(self, hosts, fields, tick, src="scan"):
        """propose FILE --tick / import --propose --tick, the body made by the command line's own function and taken
        as the daemon's net/change route takes it (round 12 review, M1)."""
        srcs = {h: [src] for h in hosts}
        j = cli._propose_body(list(hosts), dict(fields), srcs, srcs, {h: [N.origin_id(src)] for h in hosts},
                              sorted(tick))
        self.assertEqual((j["typed"], j["ticked"]), ([], sorted(tick)))     # a tick, never typing
        return self.d.net_change(j.get('add'), j.get('remove'), j.get('fields'), keep=j.get('keep') is True,
                                 sources=j.get('sources'), origins=j.get('origins'), typed=j.get('typed'),
                                 ticked=j.get('ticked'), origin_ids=j.get('origin_ids'))

    def test_a_tick_on_a_new_line_ticks_it_and_never_types_it(self):
        """Round 12 review, M1: --tick on a line not waiting yet: ticked on the page and in the decision opened, its
        settings as given, never marked typed."""
        self.caps({"hosts": {"ok.example": {}}})
        d = self.cli_propose(["new.example", "other.example"], {"new.example": {"conns_day": 4},
                                                                "other.example": {}}, ["new.example"])
        self.assertEqual(json.loads(d["content"])["net"]["hosts"]["new.example"], {"conns_day": 4})
        self.assertNotIn("other.example", json.loads(d["content"])["net"]["hosts"])
        v = self.d.net_view()
        self.assertEqual(v["ticked"]["add"], ["new.example"])
        self.assertEqual(v["pending"]["typed"], [])

    def test_the_not_listed_answer_says_since_when(self):
        """AL37 as amended (round 11 review, L3): after the owner's reset (or a state moved aside), and for a state from
        before the filter, a tick on a host not listed says it was not on the list since the filter started."""
        self.caps({"hosts": {"ok.example": {}}})
        self.open("before.example")
        path = self.broken()
        self.d.net_reset_state()
        with self.assertRaises(core.Refused) as e:
            self.d.net_tick("before.example", True)
        since = self.d.net.s["tried_seen_since"]
        self.assertIn("before.example was not on the list since %s." % since, str(e.exception))
        self.assertEqual(since, self.d.net._iso())                   # the reset's time
        # moved aside while unreadable: the same, since the move
        self.d.k.flush()
        self.d._stop = True
        with open(path, "w") as f:
            f.write("{not json")
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.t[0] += 60
        os.rename(path, path + ".aside2")
        self.d.net.tick()
        with self.assertRaises(core.Refused) as e:
            self.d.net_tick("before.example", True)
        self.assertIn("was not on the list since %s." % self.d.net._iso(), str(e.exception))
        # a state from before the filter: since its first use here, never a bare "never"
        self.t[0] += 60
        self.d.net.tick()
        s = json.load(open(path))
        for k in ("tried_seen", "tried_seen_since", "tried_gone"):
            s.pop(k, None)
        s["tried"] = {"old.example": {"count": 3, "first": "2026-01-01T00:00:00Z", "last": "2026-01-01T00:00:00Z"}}
        self.d.k.flush()
        self.d._stop = True
        with open(path, "w") as f:
            json.dump(s, f)
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        with self.assertRaises(core.Refused) as e:
            self.d.net_tick("long-ago.example", True)
        self.assertIn("was not on the list since %s." % self.d.net._iso(), str(e.exception))
        self.assertNotIn("was never on the list", str(e.exception))

    def old_state(self, drop, tried=None):
        """The daemon started again on its state with `drop` taken out of it (and `tried` put in, if given)."""
        self.d.net.save()
        path = self.d.net.path
        s = json.load(open(path))
        for k in drop:
            s.pop(k, None)
        if tried is not None:
            s["tried"] = tried
        self.d.k.flush()
        self.d._stop = True
        with open(path, "w") as f:
            json.dump(s, f)
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)

    def tick_says(self, host):
        with self.assertRaises(core.Refused) as e:
            self.d.net_tick(host, True)
        return str(e.exception)

    def test_an_old_states_listed_hosts_are_in_the_new_filter(self):
        """Round 12 review, L3, its probe: a state from before the filter, its list full: the filter starts with
        the 200 hosts listed in it, so one pushed out later (and no longer among the last dropped) is never said to
        have been off the list since the filter's start; a host never listed is."""
        self.caps({"hosts": {"ok.example": {}}})
        iso = "2026-12-01T00:00:00Z"
        self.old_state(("tried_seen", "tried_seen_since", "tried_gone", "tried_admit"),
                       {"old%03d.example" % j: {"count": 1, "first": iso, "last": iso, "score": 1,
                                                "at": self.t[0] - 7200} for j in range(200)})
        self.d.net.was_listed("probe-first-use.example")             # the filter's first use: its start
        since = self.d.net.s["tried_seen_since"]
        self.assertIn("old000.example", self.d.net.s["tried"])         # on the list at the filter's start
        i = 0
        while len(self.d.net.s.get("tried_gone") or []) < 256 or "old000.example" in self.d.net.s["tried_gone"]:
            self.t[0] += 7.0                                           # under the cap: 8 or 9 new names a minute
            self.open("new%05d.example" % i)
            i += 1
            self.assertLess(i, 20000)
        self.assertNotIn("old000.example", self.d.net.s["tried"])
        said = self.tick_says("old000.example")
        self.assertNotIn("was not on the list since", said)
        self.assertIn("isn't on the list now: if it was, it has gone", said)
        self.assertIn("never-listed.example was not on the list since %s." % since,
                      self.tick_says("never-listed.example"))

    def test_a_kept_filter_without_its_start_is_seeded_with_the_hosts_listed(self):
        """Round 13 review, L1, its probe (probe_filter.py): a state as round 10 wrote it after a round 9 state, the
        filter there, empty, with no start, and 200 hosts listed that were never put in it: the start given at its
        first use comes with every host listed then, so one of them pushed out later is never said to have been off
        the list since then. A reset gives a true time, never "None"."""
        import base64
        self.caps({"hosts": {"ok.example": {}}})
        iso = "2026-12-01T00:00:00Z"
        self.old_state(("tried_seen_since", "tried_gone", "tried_admit"),
                       {"old%03d.example" % j: {"count": 1, "first": iso, "last": iso, "score": 1,
                                                "at": self.t[0] - 7200} for j in range(200)})
        s = json.load(open(self.d.net.path))
        s["tried_seen"] = base64.b64encode(bytes(N.TRIED_SEEN_BYTES)).decode()    # round 10's: none of them in it
        self.d.k.flush()
        self.d._stop = True
        with open(self.d.net.path, "w") as f:
            json.dump(s, f)
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.d.net.was_listed("probe-first-use.example")
        since = self.d.net.s["tried_seen_since"]
        self.assertIn("old000.example", self.d.net.s["tried"])
        i = 0
        while len(self.d.net.s.get("tried_gone") or []) < 256 or "old000.example" in self.d.net.s["tried_gone"]:
            self.t[0] += 7.0
            self.open("new%05d.example" % i)
            i += 1
            self.assertLess(i, 20000)
        said = self.tick_says("old000.example")
        self.assertNotIn("was not on the list since", said)
        self.assertIn("isn't on the list now: if it was, it has gone", said)
        self.assertIn("never-listed.example was not on the list since %s." % since,
                      self.tick_says("never-listed.example"))
        # a reset: since the reset, true of a host listed before it, never "None"
        self.open("before.example")
        self.d.net.save()
        with open(self.d.net.path, "w") as f:
            f.write("{bad")
        self.d.k.flush()
        self.d._stop = True
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.assertTrue(self.d.net.broken)
        self.t[0] += 60
        self.d.net_reset_state()
        said = self.tick_says("before.example")
        self.assertNotIn("None", said)
        self.assertIn("before.example was not on the list since %s." % self.d.net.s["tried_seen_since"], said)

    def test_a_filter_from_earlier_code_starts_again(self):
        """Round 14 review, L3, its probe (probe_r11_state.py): a state as round 11's code wrote it, the filter kept
        with its start but without the hosts listed then, and no mark of this code: the filter starts again at its
        first use, with every host listed then, so one of them pushed out later is never said to have been off the
        list since a time at which it was listed."""
        import base64
        self.caps({"hosts": {"ok.example": {}}})
        iso = "2026-12-01T00:00:00Z"
        self.old_state(("tried_seen_since", "tried_gone", "tried_admit", "tried_seen_v"),
                       {"old%03d.example" % j: {"count": 1, "first": iso, "last": iso, "score": 1,
                                                "at": self.t[0] - 7200} for j in range(200)})
        s = json.load(open(self.d.net.path))
        s["tried_seen"] = base64.b64encode(bytes(N.TRIED_SEEN_BYTES)).decode()     # not seeded (round 11)
        s["tried_seen_since"] = "2026-12-10T00:00:00Z"                             # but with its start (round 11)
        s.pop("tried_seen_v", None)                                                # and no mark: no code before had one
        self.d.k.flush()
        self.d._stop = True
        with open(self.d.net.path, "w") as f:
            json.dump(s, f)
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.assertIn("old000.example", self.d.net.s["tried"])
        i = 0
        while len(self.d.net.s.get("tried_gone") or []) < 256 or "old000.example" in self.d.net.s["tried_gone"]:
            self.t[0] += 7.0
            self.open("new%05d.example" % i)
            i += 1
            self.assertLess(i, 20000)
        said = self.tick_says("old000.example")
        self.assertNotIn("was not on the list since", said)
        self.assertIn("isn't on the list now: if it was, it has gone", said)
        self.assertNotEqual(self.d.net.s["tried_seen_since"], "2026-12-10T00:00:00Z")     # started again
        self.assertEqual(self.d.net.s["tried_seen_v"], N.TRIED_SEEN_V)
        # a filter this code made is kept as it is: started again, the daemon reads it back unchanged
        since = self.d.net.s["tried_seen_since"]
        self.d.net.save()
        self.d.k.flush()
        self.d._stop = True
        self.t[0] += 60
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.assertEqual(self.d.net.was_listed("never-listed.example"), ("since", since))

    def test_a_line_whose_settings_arent_an_object_is_left_out(self):
        """Round 14 review, L6: settings given as text or as a list of pairs leave that line out, with its reason, as
        any line that can't be signed; the owner's other lines stay, and the bad one never waits in the proposal."""
        self.caps({"hosts": {"ok.example": {}}})
        for bad in ("ab", [["conns_day", 3]], 7):
            self.d.net_pending_clear()
            d = self.d.net_change(["bad.example", "good.example"], [], {"bad.example": bad, "good.example": {}},
                                  keep=True, sources={}, typed=[], ticked=["bad.example", "good.example"])
            self.assertEqual(d["dropped"], [{"line": "bad.example", "why": "its settings are written as %s, not as "
                                             "{name: number, ...}" % type(bad).__name__}])
            self.assertEqual(json.loads(d["content"])["net"]["hosts"], {"ok.example": {}, "good.example": {}})
            self.assertEqual(self.d.net_view()["pending"]["add"], ["good.example"])

    def test_a_filter_kept_without_its_start_never_says_since_none(self):
        """Round 12 review, L4, its probe: a state with the filter and no start (round 10's): the answer says since
        the first use here, never "since None"; and an answer with no time is the hedged one."""
        self.caps({"hosts": {"ok.example": {}}})
        self.open("a.example")
        self.old_state(("tried_seen_since",))
        self.t[0] += 60
        said = self.tick_says("never.example")
        self.assertNotIn("None", said)
        self.assertIn("never.example was not on the list since %s." % self.d.net._iso(), said)
        self.assertEqual(self.d.net.was_listed("a.example")[0], "maybe")   # listed before: in the filter kept
        self.d.net.s.pop("tried_seen_since")                               # and were the time lost again
        self.assertEqual(self.d.net.was_listed("never.example"), ("maybe", None))

    def test_a_proposal_merged_while_another_is_dropped_stays(self):
        """Round 12 review, L5, its forced interleaving: net_pending() finds every line of the proposal it read in
        force and drops it; allowlist add merges a new proposal between its read and the drop: the new one stays,
        with its tick."""
        import threading
        self.caps({"hosts": {"ok.example": {}}})
        self.add_typed("old.example", {})
        cb = self.d.k.on_recorded                    # signed, and the daemon not told yet (the gap before the hook)
        self.d.k.on_recorded = None
        self.sign_add(add=["old.example"])
        self.d.k.on_recorded = cb
        realP = self.d.k.P
        go, done, holder = threading.Event(), threading.Event(), {}

        class Slow:
            def __init__(self, P):
                self.P = P

            def read(self, path):
                if threading.current_thread() is holder.get("a") and not go.is_set():
                    go.set()
                    done.wait(5)
                return self.P.read(path)

            def __getattr__(self, k):
                return getattr(self.P, k)
        self.d.k.P = lambda: Slow(realP())
        a = threading.Thread(target=self.d.net_pending)
        holder["a"] = a
        a.start()
        try:
            self.assertTrue(go.wait(5))
            self.add_typed("typed.example", {"ask": 1})                # the owner's allowlist add, meanwhile
            self.assertEqual(self.d.S["net_pending"]["add"], ["typed.example"])
        finally:
            done.set()
            a.join(10)
            self.d.k.P = realP
        v = self.d.net_view()
        self.assertEqual(v["pending"]["add"], ["typed.example"])
        self.assertEqual(v["pending"]["fields"]["typed.example"], {"ask": 1})
        self.assertEqual(v["ticked"]["add"], ["typed.example"])

    def test_typed_lines_are_never_cut(self):
        """AL37 as amended (round 11 review, L5, its probe): a typed line waiting, three lines waiting, then two large
        imports, the second naming the typed host last: the typed line stays waiting and ticked."""
        self.caps({"hosts": {"ok.example": {}}})
        self.add_typed("needs-me.example", {})
        self.imp(["waiting%d.example" % i for i in range(3)], src="hosts: /srv/owner/list.txt:1")
        self.imp(["first%04d.example" % i for i in range(N.PENDING_MAX)])
        out = self.imp(["planted%04d.example" % i for i in range(N.PENDING_MAX - 1)] + ["needs-me.example"])
        v = self.d.net_view()
        self.assertIn("needs-me.example", v["pending"]["add"])
        self.assertEqual(v["pending"]["add"][0], "needs-me.example")
        self.assertIn("needs-me.example", v["ticked"]["add"])
        self.assertNotIn("needs-me.example", out["pending_dropped"])
        self.assertEqual(len(v["pending"]["add"]), N.PENDING_MAX)

    def race(self, other):
        """A tick on y.example held inside its read while OTHER runs in another thread (the review's interleavings)."""
        import threading
        real = self.d.net_ticked
        go, done = threading.Event(), threading.Event()

        def slow(*a, **k):
            out = real(*a, **k)
            go.set()
            done.wait(2)
            return out
        self.d.net_ticked = slow
        th = threading.Thread(target=self.d.net_tick, args=("y.example", True))
        th.start()
        go.wait(5)
        self.d.net_ticked = real
        o = threading.Thread(target=other)
        o.start()
        done.set()
        th.join()
        o.join()

    def test_a_typed_tick_survives_a_racing_tick(self):
        """Round 11 review, L6: allowlist add during a tick on another line: both ticks stay."""
        self.caps({"hosts": {"ok.example": {}}})
        self.open("y.example")
        self.race(lambda: self.add_typed("typed.example", {}))
        self.assertEqual(sorted(self.d.S["net_ticked"]["add"]), ["typed.example", "y.example"])

    def test_a_caps_change_racing_a_tick_isnt_undone(self):
        """Round 11 review, L6: x.example's tick dropped as x is signed, while a tick on y.example is taken: x's tick
        doesn't come back; removed and refused again, x is unticked."""
        self.caps({"hosts": {"ok.example": {}}})
        self.open("x.example")
        self.open("y.example")
        self.d.net_tick("x.example", True)

        def sign_x():
            v = self.d.net_change(["x.example"], [])
            self.d.k.record(v["decision_hash"], K.webauthn_approval(self.rig.mac_key,
                                                                    self.rig.assert_on(v["decision_hash"])), "elsewhere")
        self.race(sign_x)
        self.assertEqual(self.d.S["net_ticked"]["add"], ["y.example"])
        self.t[0] += 3600
        self.sign_add(remove=["x.example"])
        self.open("x.example")
        self.assertEqual(self.d.net_view()["ticked"]["add"], ["y.example"])

    def test_typed_lines_start_ticked(self):
        """AL37: a line the owner typed (allowlist add) starts ticked, kept by the daemon; an import's lines don't."""
        self.caps({"hosts": {"ok.example": {}}})
        self.d.net_change(["typed.example", "imported.example"], keep=True, typed=["typed.example"], ticked=[])
        self.assertEqual(self.d.net_view()["ticked"]["add"], ["typed.example"])
        self.d.net_tick("imported.example", True)
        self.assertEqual(self.d.net_view()["ticked"]["add"], ["typed.example", "imported.example"])
        self.d.net_pending_clear()
        self.assertEqual(self.d.net_view()["ticked"]["add"], [])

    def test_counts_restarted_at_start(self):
        """Round 7 review, N4: a start with no net.json that isn't the first start is a row saying the counts
        started again; the first start isn't."""
        self.assertEqual(rows(self.d, "net-counts-restarted"), [])
        self.d.k.flush()
        self.d._stop = True
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        self.assertEqual(rows(self.d, "net-counts-restarted"), [])      # net.json made at the first start
        os.remove(self.d.net.path)
        self.d.k.flush()
        self.d._stop = True
        self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                             clock=lambda: self.t[0], watch=False)
        [r] = rows(self.d, "net-counts-restarted")
        self.assertIn("net.json wasn't there at start, and it isn't the first start", r["data"]["why"])

    def test_the_grace_is_given_once(self):
        """Round 6 review, note 2: a daemon restarted every 60 s for 5 minutes: the backstop fires once the first
        start's grace has run out, not after the last start's."""
        self.caps({"hosts": {"ok.example": {}}})
        cid = os.urandom(8).hex()
        self.d.net.open(cid, "ok.example", 443, "tls", "b0")
        self.t[0] += 60                                   # the lease (30 s) has ended
        first = self.t[0]
        fired = None
        for _ in range(5):
            self.d.k.flush()
            self.d._stop = True
            self.d = core.Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"),
                                 clock=lambda: self.t[0], watch=False)
            for _ in range(6):
                self.t[0] += 10
                self.d.net.tick()
                if fired is None and [r for r in rows(self.d, "net") if r["data"]["cid"] == cid]:
                    fired = self.t[0]
        self.assertIsNotNone(fired)
        self.assertLessEqual(fired - first, N.EXPIRE_S + 10)
        self.assertGreater(fired - first, N.EXPIRE_S - 10)

    def test_counted_connection_rows_hourly(self):
        """AL13 as amended (round 2 review, M1): 61 connections in a minute with rows_per_min 60, the last kept open
        three hours: its start is a count, and it has a still_open row each hour and a row when it ends."""
        self.caps({"hosts": {"ok.example": {}}, "limits": {"rows_per_min": 60, "conns_per_min": 5000,
                                                           "open_max": 64}})
        base = (int(self.t[0] // 60) + 1) * 60
        self.t[0] = base + 1
        for _ in range(60):
            cid, _ = self.open("ok.example")
            self.d.net.close(cid, 1, 1, "closed")
        last, v = self.open("ok.example")
        self.assertEqual(v["verdict"], "allowed")
        self.assertFalse(self.d.net.s["open"][last].get("row"))     # its start is a count
        for _ in range(3):
            self.t[0] += 3601
            self.d.net.more(last, 10, 10)
            self.d.net.tick()
        mine = [r for r in rows(self.d, "net") if r["data"]["cid"] == last]
        self.assertEqual(len(mine), 3)
        self.assertTrue(all(r["data"].get("still_open") for r in mine))
        self.d.net.close(last, 20, 20, "closed")
        mine = [r for r in rows(self.d, "net") if r["data"]["cid"] == last]
        self.assertEqual(mine[-1]["data"]["ended"], "closed")
        self.assertEqual(len([r for r in rows(self.d, "net") if not r["data"].get("still_open")]), 61)

    def test_a_model_api_is_warned_of_before_signing(self):
        """AL14 as amended: a change that would sign a model API's host says so, before anything is signed, wherever
        the line came from (typed, or kept for the page)."""
        self.caps({"hosts": {"ok.example": {}}})
        v = self.d.net_change(["bedrock-runtime.us-east-1.api.aws"], typed=["bedrock-runtime.us-east-1.api.aws"])
        self.assertTrue(any("bedrock-runtime.us-east-1.api.aws is a model's API" in w for w in v["warnings"]))
        v = self.d.net_change(["x.cognitiveservices.azure.com", "ok2.example"], keep=True, ticked=[])
        self.assertEqual(len(v["warnings"]), 1)
        self.assertEqual(len(self.d.net_pending()["warnings"]), 1)
        self.assertEqual(self.d.net_change(["ok2.example"])["warnings"], [])

    def test_the_443_form_is_one_key(self):
        """Round 4 review, L2: an entry written HOST:443 is HOST on every path: GET net (so check, show and the
        Limits page), today's counts, the pending change, add and remove."""
        self.caps({"hosts": {"ok.example:443": {}}})
        v = self.d.net_view()
        self.assertEqual(list(v["net"]["hosts"]), ["ok.example"])
        cid, r = self.open("ok.example")
        self.assertEqual(r["verdict"], "allowed")
        self.d.net.close(cid, 5, 6, "closed")
        self.assertEqual(self.d.net_view()["today"]["used"]["ok.example"]["up"], 5)
        self.d.net_change(["ok.example", "new.example:443"], keep=True, ticked=[])
        self.assertEqual(self.d.net_pending()["add"], ["new.example"])     # ok.example is signed already
        with self.assertRaises(core.Refused) as cm:                       # signed already, however written
            self.d.net_change(["ok.example:443"])
        self.assertIn("on the allowlist already", str(cm.exception))
        v = self.d.net_change(remove=["ok.example"])
        self.assertEqual(json.loads(v["content"])["net"]["hosts"], {})
        v = self.d.net_change(remove=["ok.example:443"])
        self.assertEqual(json.loads(v["content"])["net"]["hosts"], {})
        self.assertEqual(N.canon_key("ok.example:443"), "ok.example")
        self.assertEqual(N.canon_key("[2606:4700::1111]:443"), "[2606:4700::1111]")
        self.assertEqual(N.canon_key("ok.example:8443"), "ok.example:8443")

    def test_a_line_that_cant_be_signed_is_dropped_alone(self):
        """AL18 (PREREG Amendment 5; round 5 review, L1, its probe): a change with one good line and two that can't
        be signed keeps the good one for the page, and says which were dropped and why."""
        v = self.d.net_change(["api.good.example", "planted.example:0", "other.example:99999"], keep=True, ticked=[])
        self.assertEqual(sorted(x["line"] for x in v["dropped"]), ["other.example:99999", "planted.example:0"])
        self.assertTrue(all("port" in x["why"] for x in v["dropped"]))
        self.assertEqual(self.d.net_pending()["add"], ["api.good.example"])
        with self.assertRaises(core.Refused):
            self.d.net_change(["planted.example:0"])

    def test_model_api_never_offered(self):
        """Round 2 review, L1: a model API's host the agent tried isn't in the page's item or net/record's add."""
        self.caps({"hosts": {"ok.example": {}}})
        for h in ("api.openai.com", "api.anthropic.com", "public.example"):
            self.open(h)
        # listed, with their warning, but never offered for a tick (the 20 Dec decision keeps round 2's L1)
        hosts = {t["host"]: t for t in self.d.net.tried()["hosts"]}
        self.assertEqual(set(hosts), {"api.openai.com", "api.anthropic.com", "public.example"})
        self.assertEqual([k for k, t in hosts.items() if not (t.get("cant") or t.get("not_offered"))],
                         ["public.example"])
        self.assertIn("model's API", hosts["api.openai.com"]["warning"])
        with self.assertRaises(core.Refused):
            self.d.net_tick("api.openai.com", True)
        rec = self.d.net_record_hosts()
        self.assertEqual([a["host"] for a in rec["add"]], ["public.example"])
        left = {x["host"]: x["why"] for x in rec["left"]}
        self.assertIn("model's API", left["api.openai.com"])
        self.assertIn("model's API", left["api.anthropic.com"])

    def test_long_open_rows(self):
        self.caps({"hosts": {"ok.example": {}}})
        cid, _ = self.open("ok.example")
        for _ in range(3):
            self.t[0] += 3601
            self.d.net.more(cid, 10, 10)
            self.d.net.tick()
        still = [r for r in rows(self.d, "net") if r["data"].get("still_open")]
        self.assertEqual(len(still), 3)

    def test_warnings(self):
        """AL14: a list signing a model's API is warned of."""
        self.caps({"hosts": {"api.anthropic.com": {}, "plain.example:80": {}}})
        w = self.d.net_view()["warnings"]
        self.assertTrue(any("api.anthropic.com is a model's API" in x for x in w), w)
        self.assertEqual(len(w), 1, w)
        self.assertTrue(self.d.today()["net"]["warnings"])

    def test_status_says_the_warnings(self):
        """AL14: status says a model API's host is on the list (and the list, and what was tried)."""
        import contextlib
        import io
        from trigpoint_daemon import cli
        self.caps({"hosts": {"api.anthropic.com": {}}})
        self.open("tried.example")
        today, lim = self.d.today(), {"caps": self.d.gate.caps()}
        real = cli._call
        cli._call = lambda state, method, path, body=None, **kw: today if path == "today" else lim
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                try:
                    cli.main(["status", "--state", self.d.state_dir])
                except (KeyError, TypeError, SystemExit):
                    pass                                 # the rest of status needs the running daemon's answers
        finally:
            cli._call = real
        text = out.getvalue()
        self.assertIn("allowlist: 1 host", text)
        self.assertIn("allowlist: warning: api.anthropic.com is a model's API", text)
        self.assertIn("allowlist: 1 host the agent tried isn't on it: listed on the Limits page, unticked", text)

    def test_record_hosts(self):
        """AL19, AL28: the hosts refused on the record, with counts, never this machine or a private address."""
        self.caps({"hosts": {"signed.example": {}}})
        for _ in range(40):
            self.open("a.example")
        self.open("b.example")
        self.open("c.example", 8443)
        for h, p in (("127.0.0.1", 784), ("10.1.2.3", 443), ("::1", 443), ("169.254.169.254", 443),
                     ("localhost", 9000)):
            self.open(h, p)
        self.d.net.refused_batch([{"host": "signed.example", "port": 443, "why": "private-address",
                                   "ip": "127.0.0.1"}])
        out = self.d.net_record_hosts()
        add = {a["host"]: a["count"] for a in out["add"]}
        self.assertEqual(add, {"a.example": 40, "b.example": 1, "c.example:8443": 1})
        left = {x["host"]: x["why"] for x in out["left"]}
        for k in ("127.0.0.1:784", "10.1.2.3", "[::1]", "169.254.169.254", "localhost:9000", "signed.example"):
            self.assertIn(k, left)
        # the page's one item: each host once, with its count; no push for it
        tried = {h["host"]: h["count"] for h in self.d.net.tried()["hosts"]}
        offered = {h["host"]: h["count"] for h in self.d.net.tried()["hosts"] if not h.get("cant")}
        self.assertEqual(offered, {"a.example": 40, "b.example": 1, "c.example:8443": 1})
        # the rest are listed as can't be signed, with why, and offered for no tick (20 Dec decision)
        self.assertEqual(set(tried) - set(offered), {"10.1.2.3", "127.0.0.1:784", "169.254.169.254", "[::1]",
                                                     "localhost:9000"})
        self.assertFalse(any(i["kind"] not in ("ask", "alert", "proposal") for i in self.d.needs_you()))
        # and it reads the same from the record alone once the day's counts are written
        self.t[0] += 86400
        self.d.net.tick()
        add2, _ = N.record_hosts(rows(self.d), None, {"signed.example"})
        self.assertEqual({a["host"]: a["count"] for a in add2}, add)

    def test_change_one_signature(self):
        """allowlist add, remove: one caps decision each, the rest of the caps as signed."""
        self.caps({"hosts": {"a.example": {}}})
        v = self.d.net_change(add=["b.example:8443"], fields={"b.example:8443": {"ask": 1}})
        self.d.k.record(v["decision_hash"], K.webauthn_approval(self.rig.mac_key,
                                                                 self.rig.assert_on(v["decision_hash"])), "local page")
        self.assertEqual(self.d.net_view()["net"]["hosts"], {"a.example": {}, "b.example:8443": {"ask": 1}})
        v = self.d.net_change(remove=["a.example"])
        self.d.k.record(v["decision_hash"], K.webauthn_approval(self.rig.mac_key,
                                                                 self.rig.assert_on(v["decision_hash"])), "local page")
        self.assertEqual(list(self.d.net_view()["net"]["hosts"]), ["b.example:8443"])
        self.assertEqual(self.d.gate.caps()["day_cents"], 500)


if __name__ == "__main__":
    unittest.main()
