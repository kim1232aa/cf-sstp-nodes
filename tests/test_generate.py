import base64
import unittest

import generate


class TestGenerate(unittest.TestCase):
    def test_parse_vpngate_csv_filters_tcp_only(self):
        tcp_cfg = base64.b64encode(b"proto tcp\nremote 1.2.3.4 1822\n").decode()
        udp_cfg = base64.b64encode(b"proto udp\nremote 5.6.7.8 1194\n").decode()
        csv_text = (
            "*vpn_servers\n"
            "#HostName,IP,Score\n"
            f"vpn111,1.2.3.4,100,10,1000,Japan,JP,1,1,1,1,2weeks,op,,{tcp_cfg}\n"
            f"vpn222,5.6.7.8,100,10,1000,Japan,JP,1,1,1,1,2weeks,op,,{udp_cfg}\n"
        )
        got = generate.parse_vpngate_csv(csv_text)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["host"], "vpn111.opengw.net")
        self.assertEqual(got[0]["port"], 1822)
        self.assertEqual(got[0]["cc"], "JP")

    def test_merge_and_dedupe_prefers_playwjj(self):
        pw = [{"src": "playwjj", "host": "a.opengw.net", "port": 443, "recorded_ip": "1.1.1.1", "cc": "JP", "res": "residential", "org": "KDDI", "lat": 200}]
        vg = [{"src": "vpngate", "host": "a.opengw.net", "port": 443, "recorded_ip": "1.1.1.1", "cc": "JP", "res": "", "org": "", "lat": None}]
        merged = generate.merge_candidates([pw, vg])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["org"], "KDDI")
        self.assertEqual(merged[0]["srcs"], ["playwjj", "vpngate"])

    def test_format_outputs_naming_uniqueness_and_no_comments(self):
        items = [
            {"host": "public-vpn-1.opengw.net", "port": 443, "ip": "219.100.37.1", "cc": "JP", "res": "", "org": "SoftEther Corporation", "lat": 300, "tcp_ms": 50},
            {"host": "vpn1.opengw.net", "port": 1822, "ip": "59.1.1.1", "cc": "JP", "res": "residential", "org": "KDDI CORPORATION", "lat": 100, "tcp_ms": 40},
            {"host": "vpn2.opengw.net", "port": 1900, "ip": "59.1.1.2", "cc": "JP", "res": "residential", "org": "KDDI", "lat": 150, "tcp_ms": 45},
            {"host": "vpn3.opengw.net", "port": 995, "ip": "103.1.1.1", "cc": "VN", "res": "datacenter", "org": "GSL Networks Pty LTD", "lat": 120, "tcp_ms": 60},
        ]
        entries = ["cf.example.com:443", "edge.example.com:443"]
        lines, summary = generate.format_outputs(items, {}, entries)
        self.assertEqual(summary["total"], 4)
        self.assertFalse(any(line.startswith("#") for line in lines))
        self.assertEqual(
            lines,
            [
                "cf.example.com:443#JP住宅·KDDI-01$sstp://vpn:vpn@vpn1.opengw.net:1822",
                "edge.example.com:443#JP住宅·KDDI-02$sstp://vpn:vpn@vpn2.opengw.net:1900",
                "cf.example.com:443#JP机房·SoftEther-01$sstp://vpn:vpn@public-vpn-1.opengw.net:443",
                "edge.example.com:443#VN机房·GSL-01$sstp://vpn:vpn@vpn3.opengw.net:995",
            ],
        )


    def test_dedupe_by_endpoint_and_datacenter_keywords(self):
        items = [
            {"srcs": ["vpngate"], "host": "a.opengw.net", "port": 443, "ip": "1.2.3.4", "cc": "JP", "res": "", "org": "", "lat": None, "tcp_ms": 50},
            {"srcs": ["playwjj"], "host": "b.opengw.net", "port": 443, "ip": "1.2.3.4", "cc": "JP", "res": "residential", "org": "KDDI", "lat": 200, "tcp_ms": 60},
        ]
        deduped = generate.dedupe_by_endpoint(items)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["host"], "b.opengw.net")
        self.assertEqual(generate.classify_kind("", "vpn99.opengw.net", "Microsoft Corporation", {}), "机房")
        self.assertEqual(generate.classify_kind("", "vpn88.opengw.net", "KDDI", {"mobile": True}), "移动")

    def test_parse_and_filter_entries(self):
        raw = "saas.sin.fan:443#remark\nskk.moe, saas.sin.fan:443\ncf.tencentapp.cn:443#dead\n"
        parsed = generate.parse_entries(raw)
        self.assertEqual(parsed, ["saas.sin.fan:443", "skk.moe:443", "cf.tencentapp.cn:443"])

        def fake_resolve(host: str) -> str:
            if host == "cf.tencentapp.cn":
                raise OSError("nxdomain")
            return "104.16.0.1"

        self.assertEqual(
            generate.filter_live_entries(parsed, resolver=fake_resolve),
            ["saas.sin.fan:443", "skk.moe:443"],
        )


if __name__ == "__main__":
    unittest.main()
