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

    def test_apply_sstp_probe_results_filters_failed_and_slow(self):
        items = [
            {"host": "fast.opengw.net", "port": 443, "ip": "1.1.1.1"},
            {"host": "slow.opengw.net", "port": 443, "ip": "1.1.1.2"},
            {"host": "chap.opengw.net", "port": 443, "ip": "1.1.1.3"},
        ]
        results = [
            {"host": "fast.opengw.net", "port": 443, "success": True, "tunnel_ms": 2100, "error": None},
            {"host": "slow.opengw.net", "port": 443, "success": True, "tunnel_ms": 4200, "error": None},
            {"host": "chap.opengw.net", "port": 443, "success": False, "tunnel_ms": None, "error": "unsupported PPP auth 0xc223"},
        ]
        got = generate.apply_sstp_probe_results(items, results, max_tunnel_ms=3000)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["host"], "fast.opengw.net")
        self.assertEqual(got[0]["tunnel_ms"], 2100)

    def test_format_outputs_caps_per_country_and_total_fastest_residential_first(self):
        items = [
            {"host": "jp_dc.opengw.net", "port": 443, "ip": "1.1.1.1", "cc": "JP", "res": "datacenter", "org": "SoftEther", "lat": None, "tcp_ms": 50, "tunnel_ms": 900},
            {"host": "jp_slow_a.opengw.net", "port": 443, "ip": "1.1.1.2", "cc": "JP", "res": "residential", "org": "AIS-ISP", "lat": None, "tcp_ms": 50, "tunnel_ms": 2900},
            {"host": "jp_fast_z.opengw.net", "port": 443, "ip": "1.1.1.3", "cc": "JP", "res": "residential", "org": "Sony", "lat": None, "tcp_ms": 50, "tunnel_ms": 1800},
            {"host": "jp_mid_k.opengw.net", "port": 443, "ip": "1.1.1.4", "cc": "JP", "res": "residential", "org": "KDDI", "lat": None, "tcp_ms": 50, "tunnel_ms": 2100},
            {"host": "kr_fast.opengw.net", "port": 443, "ip": "2.2.2.1", "cc": "KR", "res": "residential", "org": "KT", "lat": None, "tcp_ms": 50, "tunnel_ms": 2500},
            {"host": "us_fast.opengw.net", "port": 443, "ip": "3.3.3.1", "cc": "US", "res": "residential", "org": "Cox", "lat": None, "tcp_ms": 50, "tunnel_ms": 700},
        ]
        lines, summary = generate.format_outputs(
            items, {}, ["cf.example.com:443"], max_per_country=2, max_total_nodes=4
        )
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["tunnel_ms"], {"min": 700, "avg": 1775, "max": 2500})
        hosts_out = [l.split("@", 1)[1] for l in lines]
        self.assertEqual(
            hosts_out,
            [
                "jp_fast_z.opengw.net:443",
                "jp_mid_k.opengw.net:443",
                "kr_fast.opengw.net:443",
                "us_fast.opengw.net:443",
            ],
        )


if __name__ == "__main__":
    unittest.main()
