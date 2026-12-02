#!/usr/bin/env python3
"""Aggregate VPN Gate SSTP nodes from community verified feeds and official CSV,
probe TCP reachability, enrich ISP/datacenter metadata, and write nodes.txt."""

from __future__ import annotations

import base64
import collections
import concurrent.futures
import csv
import datetime as dt
import json
import os
import pathlib
import re
import socket
import sys
import time
import urllib.error
import urllib.request

DEFAULT_PLAYWJJ_URL = "https://playwjj.github.io/gate/data.json"
DEFAULT_JERYLIHUB_URL = "https://jerylihub.github.io/gate/data.json"
DEFAULT_VPNGATE_URL = "https://www.vpngate.net/api/iphone/"
DEFAULT_IP_API_URL = (
    "http://ip-api.com/batch"
    "?fields=status,message,query,countryCode,isp,org,as,asname,hosting,mobile"
)
DEFAULT_ENTRIES = (
    "saas.sin.fan:443",
    "cloudflare.182682.xyz:443",
    "skk.moe:443",
    "bestcf.030101.xyz:443",
    "cf.877774.xyz:443",
    "yg1.ygkkk.dpdns.org:443",
    "cf.090227.xyz:443",
    "cf.3666888.xyz:443",
    "ct.877774.xyz:443",
)

COUNTRY_PRIORITY = {
    "JP": 0,
    "KR": 1,
    "US": 2,
    "VN": 3,
    "TH": 4,
    "ID": 5,
    "SG": 6,
    "TW": 7,
    "HK": 8,
    "RU": 9,
}

DATACENTER_KEYWORDS = (
    "softether",
    "microsoft",
    "amazon",
    "aws",
    "google",
    "oracle",
    "digitalocean",
    "vultr",
    "linode",
    "akamai",
    "ovh",
    "hetzner",
    "gsl",
    "m247",
    "datawagon",
    "choopa",
    "contabo",
    "racknerd",
    "clouvider",
    "hostinger",
    "tencent",
    "alibaba",
    "ucloud",
    "hosting",
    "cloud",
    "vps",
    "datacenter",
    "server",
)

ISP_RULES = (
    (r"kddi|dion", "KDDI"),
    (r"softbank|ultina", "SoftBank"),
    (r"\bntt\b|\bocn\b|open computer", "NTT"),
    (r"sony", "Sony"),
    (r"jcom|jupiter", "JCOM"),
    (r"chubu", "Chubu"),
    (r"tokai", "TOKAI"),
    (r"starcat", "STARCAT"),
    (r"\bgmo\b|arteria", "GMO"),
    (r"softether", "SoftEther"),
    (r"\bgsl\b", "GSL"),
    (r"korea telecom|\bkt\b|kornet", "KT"),
    (r"sk broadband|\bskb\b|broadnnet", "SKB"),
    (r"lg powercomm|lg dacom|lg uplus|lgu\+|boranet", "LGU+"),
    (r"lg hellovision|hvbucheon", "LGHello"),
    (r"\bfpt\b", "FPT"),
    (r"\bvnpt\b", "VNPT"),
    (r"viettel", "Viettel"),
    (r"rostelecom|sibirtelecom", "Rostelecom"),
    (r"redcom", "Redcom"),
    (r"advanced wireless|\bais\b", "AIS"),
    (r"\btrue\b|trueinternet", "True"),
    (r"telekomunikasi indonesia|\btelkom\b", "TelkomID"),
    (r"linknet|fastnet", "LinkNet"),
    (r"m247", "M247"),
    (r"datawagon|uk dedicated", "DataWagon"),
    (r"microsoft", "Azure"),
    (r"amazon", "AWS"),
    (r"google", "GCP"),
    (r"oracle", "Oracle"),
    (r"etisalat|emirates telecom", "Etisalat"),
)


def load_dotenv(path: pathlib.Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


def fetch_text(url: str, timeout: float = 20.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cf-sstp-nodes/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_gate_json(payload: str, source: str) -> list[dict]:
    data = json.loads(payload)
    items: list[dict] = []
    for cdata in data.get("countries", {}).values():
        group_cc = (cdata.get("code") or "").upper()
        for node in cdata.get("nodes", []):
            host = (node.get("host") or "").strip()
            port = node.get("port")
            if not host or not port:
                continue
            ex = node.get("exit") or {}
            items.append(
                {
                    "src": source,
                    "host": host,
                    "port": int(port),
                    "recorded_ip": (ex.get("ip") or node.get("ip") or "").strip(),
                    "cc": (node.get("country_code") or group_cc).upper(),
                    "res": (node.get("residential") or "").strip().lower(),
                    "org": (ex.get("org") or "").strip(),
                    "lat": node.get("latency_ms"),
                }
            )
    return items


def parse_vpngate_csv(payload: str) -> list[dict]:
    items: list[dict] = []
    rows = [
        line
        for line in payload.splitlines()
        if line and not line.startswith("*") and not line.startswith("#")
    ]
    for row in csv.reader(rows):
        if len(row) < 15:
            continue
        try:
            cfg = base64.b64decode(row[14]).decode("utf-8", errors="replace")
        except Exception:
            continue
        proto_m = re.search(r"^proto\s+(\w+)", cfg, re.M)
        remote_m = re.search(r"^remote\s+\S+\s+(\d+)", cfg, re.M)
        if not proto_m or proto_m.group(1).lower() != "tcp" or not remote_m:
            continue
        raw_host = row[0].strip()
        if not raw_host:
            continue
        host = raw_host if "." in raw_host else f"{raw_host}.opengw.net"
        items.append(
            {
                "src": "vpngate",
                "host": host,
                "port": int(remote_m.group(1)),
                "recorded_ip": row[1].strip(),
                "cc": row[6].strip().upper(),
                "res": "",
                "org": "",
                "lat": None,
            }
        )
    return items


def merge_candidates(source_lists: list[list[dict]]) -> list[dict]:
    merged: dict[str, dict] = {}
    for lst in source_lists:
        for item in lst:
            key = f"{item['host'].lower()}:{item['port']}"
            cur = merged.get(key)
            if not cur:
                entry = dict(item)
                entry["srcs"] = [item["src"]]
                merged[key] = entry
                continue
            if item["src"] not in cur["srcs"]:
                cur["srcs"].append(item["src"])
            if not cur["recorded_ip"] and item["recorded_ip"]:
                cur["recorded_ip"] = item["recorded_ip"]
            if not cur["cc"] and item["cc"]:
                cur["cc"] = item["cc"]
            if not cur["org"] and item["org"]:
                cur["org"] = item["org"]
            if not cur["res"] and item["res"]:
                cur["res"] = item["res"]
            if cur["lat"] is None and item["lat"] is not None:
                cur["lat"] = item["lat"]
    return list(merged.values())


def probe_candidate(item: dict, timeout: float, check_tcp: bool) -> dict | None:
    host = item["host"]
    port = item["port"]
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return None
    if check_tcp:
        t0 = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                pass
        except OSError:
            return None
        tcp_ms = int((time.monotonic() - t0) * 1000)
    else:
        tcp_ms = None

    out = dict(item)
    out["ip"] = ip
    out["tcp_ms"] = tcp_ms
    # Cached org/res from an upstream report only remains trustworthy if IP didn't change
    if out["recorded_ip"] and out["recorded_ip"] != ip:
        out["org"] = ""
        out["res"] = ""
    return out


def resolve_and_probe(
    candidates: list[dict], timeout: float, max_workers: int, check_tcp: bool
) -> list[dict]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(
            pool.map(lambda it: probe_candidate(it, timeout, check_tcp), candidates)
        )
    return [r for r in results if r is not None]


def dedupe_by_endpoint(items: list[dict]) -> list[dict]:
    src_rank = {"playwjj": 0, "jerylihub": 1, "vpngate": 2}
    def rank_key(it: dict) -> tuple:
        best_src = min(src_rank.get(s, 9) for s in it["srcs"])
        res_rank = 0 if it["res"] == "residential" else 1
        lat = it["lat"] if it["lat"] is not None else (it["tcp_ms"] or 99999)
        return (best_src, res_rank, lat, it["host"])

    chosen: dict[str, dict] = {}
    for it in sorted(items, key=rank_key):
        ep = f"{it['ip']}:{it['port']}"
        if ep not in chosen:
            chosen[ep] = it
    return list(chosen.values())


def enrich_ip_info(
    items: list[dict], ip_api_url: str = DEFAULT_IP_API_URL
) -> dict[str, dict]:
    need = sorted(
        {it["ip"] for it in items if it.get("ip") and (not it.get("org") or not it.get("res") or not it.get("cc"))}
    )
    info: dict[str, dict] = {}
    for i in range(0, len(need), 100):
        batch = need[i : i + 100]
        req = urllib.request.Request(
            ip_api_url,
            data=json.dumps(batch).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "cf-sstp-nodes/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                rows = json.loads(resp.read().decode("utf-8"))
                rem = resp.headers.get("X-Rl")
                ttl = resp.headers.get("X-Ttl")
            for row in rows:
                if row.get("status") == "success":
                    info[row["query"]] = row
            if rem is not None and int(rem) == 0 and ttl is not None and i + 100 < len(need):
                time.sleep(min(int(ttl) + 1, 65))
        except Exception as exc:
            print(f"[warn] ip-api batch failed: {exc}", file=sys.stderr)
    return info


def shorten_isp(org: str, isp: str, asname: str) -> str:
    combined = f"{org} {isp} {asname}".lower()
    for pattern, label in ISP_RULES:
        if re.search(pattern, combined):
            return label
    raw = org or isp or asname or "ISP"
    cleaned = re.sub(r"[^A-Za-z0-9+_-]+", " ", raw).strip()
    token = cleaned.split()[0] if cleaned else "ISP"
    return token[:10]


def classify_kind(res: str, host: str, org: str, info: dict) -> str:
    low = f"{org} {info.get('isp', '')} {info.get('asname', '')} {host}".lower()
    if (
        res == "datacenter"
        or info.get("hosting")
        or host.lower().startswith("public-vpn-")
        or any(kw in low for kw in DATACENTER_KEYWORDS)
    ):
        return "机房"
    if info.get("mobile"):
        return "移动"
    return "住宅"


def sanitize_label(text: str) -> str:
    return re.sub(r"[#$\r\n]+", "", text).strip()


def format_outputs(
    items: list[dict], ip_info: dict[str, dict], entries: list[str]
) -> tuple[list[str], dict]:
    if not entries:
        raise ValueError("entries must not be empty")

    enriched: list[dict] = []
    for it in items:
        info = ip_info.get(it["ip"], {})
        cc = (info.get("countryCode") or it.get("cc") or "XX").upper()
        org = it.get("org") or info.get("org") or ""
        kind = classify_kind(it.get("res", ""), it["host"], org, info)
        isp_tag = sanitize_label(
            shorten_isp(org, info.get("isp", ""), info.get("asname", ""))
        ) or "ISP"
        enriched.append({**it, "cc": cc, "kind": kind, "isp_tag": isp_tag})

    kind_rank = {"住宅": 0, "移动": 1, "机房": 2}
    enriched.sort(
        key=lambda x: (
            COUNTRY_PRIORITY.get(x["cc"], 99),
            x["cc"],
            kind_rank.get(x["kind"], 9),
            x["isp_tag"].lower(),
            x["lat"] if x["lat"] is not None else (x["tcp_ms"] or 99999),
            x["host"],
            x["port"],
        )
    )

    seq_counter: collections.Counter[tuple[str, str, str]] = collections.Counter()
    by_country: collections.Counter[str] = collections.Counter()
    by_kind: collections.Counter[str] = collections.Counter()
    lines: list[str] = []

    for idx, node in enumerate(enriched):
        key = (node["cc"], node["kind"], node["isp_tag"])
        seq_counter[key] += 1
        by_country[node["cc"]] += 1
        by_kind[node["kind"]] += 1
        name = sanitize_label(
            f"{node['cc']}{node['kind']}·{node['isp_tag']}-{seq_counter[key]:02d}"
        )
        entry = entries[idx % len(entries)]
        lines.append(f"{entry}#{name}$sstp://vpn:vpn@{node['host']}:{node['port']}")

    summary = {
        "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total": len(lines),
        "by_kind": dict(by_kind),
        "by_country": dict(by_country.most_common()),
        "entries": entries,
    }
    return lines, summary


def parse_entries(raw: str) -> list[str]:
    entries: list[str] = []
    seen: set[str] = set()
    for raw_line in raw.splitlines():
        head = raw_line.split("#", 1)[0].strip()
        if not head:
            continue
        for tok in re.split(r"[\s,]+", head):
            if not tok:
                continue
            item = tok if ":" in tok else f"{tok}:443"
            if item not in seen:
                seen.add(item)
                entries.append(item)
    return entries


def filter_live_entries(entries: list[str], resolver=socket.gethostbyname) -> list[str]:
    live: list[str] = []
    for entry in entries:
        host = entry.rsplit(":", 1)[0].strip("[]")
        try:
            resolver(host)
            live.append(entry)
        except OSError:
            print(f"[warn] entry failed DNS, skipping: {entry}", file=sys.stderr)
    return live or entries


def main() -> int:
    base_dir = pathlib.Path(__file__).resolve().parent
    load_dotenv(base_dir / "entries.conf")

    raw_entries = os.environ.get("ENTRIES", "")
    entries = parse_entries(raw_entries) if raw_entries.strip() else list(DEFAULT_ENTRIES)
    entries = filter_live_entries(entries)

    timeout = float(os.environ.get("TCP_TIMEOUT", "3.0"))
    max_workers = int(os.environ.get("MAX_WORKERS", "40"))
    min_nodes = int(os.environ.get("MIN_NODES", "10"))
    check_tcp = os.environ.get("REQUIRE_TCP_CHECK", "1") != "0"

    source_lists: list[list[dict]] = []
    for label, fn in (
        ("playwjj", lambda: parse_gate_json(fetch_text(os.environ.get("PLAYWJJ_URL", DEFAULT_PLAYWJJ_URL)), "playwjj")),
        ("jerylihub", lambda: parse_gate_json(fetch_text(os.environ.get("JERYLIHUB_URL", DEFAULT_JERYLIHUB_URL)), "jerylihub")),
        ("vpngate", lambda: parse_vpngate_csv(fetch_text(os.environ.get("VPNGATE_URL", DEFAULT_VPNGATE_URL), timeout=25.0))),
    ):
        try:
            got = fn()
            print(f"[info] {label}: {len(got)} candidates", file=sys.stderr)
            source_lists.append(got)
        except Exception as exc:
            print(f"[warn] {label} fetch failed: {exc}", file=sys.stderr)

    if not source_lists:
        print("[error] all upstream sources failed; keeping existing output", file=sys.stderr)
        return 1

    candidates = merge_candidates(source_lists)
    alive = resolve_and_probe(candidates, timeout=timeout, max_workers=max_workers, check_tcp=check_tcp)
    deduped = dedupe_by_endpoint(alive)
    if len(deduped) < min_nodes:
        print(
            f"[error] only {len(deduped)} alive nodes (< MIN_NODES={min_nodes}); aborting write",
            file=sys.stderr,
        )
        return 1

    ip_info = enrich_ip_info(deduped, os.environ.get("IP_API_URL", DEFAULT_IP_API_URL))
    lines, summary = format_outputs(deduped, ip_info, entries)

    out_path = pathlib.Path(os.environ.get("OUTPUT_FILE", base_dir / "nodes.txt"))
    tmp_out = out_path.with_suffix(".txt.tmp")
    tmp_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp_out.replace(out_path)

    sum_path = pathlib.Path(os.environ.get("SUMMARY_FILE", base_dir / "summary.json"))
    tmp_sum = sum_path.with_suffix(".json.tmp")
    tmp_sum.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp_sum.replace(sum_path)

    print(f"[ok] wrote {summary['total']} nodes to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
