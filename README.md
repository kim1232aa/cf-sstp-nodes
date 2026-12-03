# cf-sstp-nodes

Aggregates public VPN Gate SSTP relay nodes from multiple feeds (`playwjj`, `jerylihub`, and the official VPN Gate CSV API), probes real end-to-end SSTP + PAP + IPCP + HTTPS reachability and latency via `sstp_probe.mjs`, filters out slow/incompatible relays (`MAX_TUNNEL_MS=3000` by default, capped per country with residential priority), enriches ISP/datacenter labels, and exports `nodes.txt` for EdgeTunnel custom preferred subscriptions.

## Output Format

Each line in `nodes.txt` follows:

```text
<entry-host>:<port>#<CC><type>·<ISP>-<index>$sstp://vpn:vpn@<relay-host>:<port>
```

Example:

```text
cf.example.com:443#JP住宅·KDDI-01$sstp://vpn:vpn@vpn100000001.opengw.net:1822
```

No `#` comment header lines are included in `nodes.txt` so subscription parsers do not treat comments as nodes.

## Local Setup

1. Copy `entries.conf.example` to `entries.conf` and set `ENTRIES` to your Cloudflare preferred entry domains/IPs:

   ```sh
   cp entries.conf.example entries.conf
   ```

2. Run tests and generate `nodes.txt`:

   ```sh
   python3 -m unittest discover -s tests
   ./sync.sh
   ```

3. Optional systemd timer (runs every 1 hour):

   ```sh
   sudo cp deploy/sstp-gate.service deploy/sstp-gate.timer /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now sstp-gate.timer
   ```

## Notes

- All upstream relays come from public volunteer servers listed on VPN Gate (`vpngate.net`). Stability, bandwidth, and privacy are not guaranteed; avoid routing sensitive accounts through public relays.
