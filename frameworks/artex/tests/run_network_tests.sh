#!/usr/bin/env bash
# Run the Zeek script and the Suricata rules against tests/artex-sample.pcap and check the expected hits.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
pcap=tests/artex-sample.pcap
python3 ../../tools/build_feeds.py >/dev/null

echo "== Suricata"
cat suricata/artex.rules suricata/artex-ip.rules > "$work/all.rules"
suricata -k none -r "$pcap" -S "$work/all.rules" -l "$work" >/dev/null 2>&1
got_sids=$(grep -o '\[1:[0-9]*:' "$work/fast.log" | cut -d: -f2 | sort -u | tr '\n' ' ')
echo "alerts: $got_sids"
fail=0
for sid in 3800001 3800008 3800020 3800022 3800023 3800025 3800040 3800060 3800062 3800063 3800065 3800066 3800067 3800042 3800081 3800082 3800083 3800084 3800085 3800086 3800088; do
  if ! grep -q "\[1:$sid:" "$work/fast.log"; then echo "MISSING suricata sid $sid"; fail=1; fi
done
if grep -q "198.51.100.7" "$work/fast.log"; then echo "FALSE POSITIVE on benign browser request"; fail=1; fi
if grep -q "198.51.100.8" "$work/fast.log"; then echo "FALSE POSITIVE on a realm that only starts with Artex"; fail=1; fi
if grep -q "198.51.100.9" "$work/fast.log"; then echo "FALSE POSITIVE on a page that only mentions the title ending"; fail=1; fi

echo "== Zeek"
(cd "$work" && zeek -C -r "$OLDPWD/$pcap" "$OLDPWD/zeek/artex" >/dev/null)
notices=$(cut -f11 "$work/notice.log" 2>/dev/null | grep '^ARTEX' | sort -u | tr '\n' ' ' || true)
echo "notices: $notices"
for n in ARTEX::User_Agent ARTEX::Probe_Marker ARTEX::Probe_Path ARTEX::JWT_Alg_None ARTEX::Console_Page ARTEX::Console_Auth; do
  if ! grep -q "$n" "$work/notice.log"; then echo "MISSING zeek notice $n"; fail=1; fi
done
# User agent names match in any case, and alg:none tokens with typ after alg and with the NONE spelling are caught.
notice_has() { { grep "$1" "$work/notice.log" 2>/dev/null || true; } | grep -qF -- "$2"; }
for ua in "artex-pentest/1.0" "ScopeWeaver/1.0" "ARTEX-PENTEST/1.0"; do
  if ! notice_has ARTEX::User_Agent "$ua"; then echo "MISSING zeek user agent notice for $ua"; fail=1; fi
done
for jwt in "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30." "eyJhbGciOiJOT05FIn0.e30."; do
  if ! notice_has ARTEX::JWT_Alg_None "$jwt"; then echo "MISSING zeek alg:none notice for $jwt"; fail=1; fi
done
# Renamed consoles: the Japanese title ending (from 10.0.0.21), the Pojun description (10.0.0.22) and the stock Chinese
# page description (10.0.0.25), the English, Chinese and Korean title endings (10.0.0.26 to 10.0.0.28); the realm
# (10.0.0.23) and the proxy header (10.0.0.24) in front of consoles.
for who in 10.0.0.21 10.0.0.22 10.0.0.25 10.0.0.26 10.0.0.27 10.0.0.28; do
  if ! notice_has ARTEX::Console_Page "$who"; then echo "MISSING zeek console page notice for the request from $who"; fail=1; fi
done
for who in 10.0.0.23 10.0.0.24; do
  if ! notice_has ARTEX::Console_Auth "$who"; then echo "MISSING zeek console auth notice for the request from $who"; fail=1; fi
done
if grep -q "198.51.100.7" "$work/notice.log"; then echo "FALSE POSITIVE zeek notice on benign browser request"; fail=1; fi
if grep -q "198.51.100.8" "$work/notice.log"; then echo "FALSE POSITIVE zeek notice on a realm that only starts with Artex"; fail=1; fi
if grep -q "198.51.100.9" "$work/notice.log"; then echo "FALSE POSITIVE zeek notice on a page that only mentions the title ending"; fail=1; fi

echo "== Zeek intel"
# The Intel framework reads files asynchronously, so a short pcap can finish before the file loads.
# This check waits for the file, then looks up indicators of each type.
cat > "$work/intel.zeek" <<ZEEK
@load frameworks/intel/seen
redef Intel::read_files += { "$PWD/zeek/intel/artex.intel" };
redef exit_only_after_terminate = T;
event td_stop() { terminate(); }
event zeek_init() { schedule 20sec { td_stop() }; }
event Input::end_of_data(name: string, source: string)
    {
    Intel::seen([\$indicator="nginxmysql.com", \$indicator_type=Intel::DOMAIN, \$where=DNS::IN_REQUEST]);
    Intel::seen([\$host=199.19.95.66, \$where=Conn::IN_RESP]);
    Intel::seen([\$indicator="artex-pentest/1.0", \$indicator_type=Intel::SOFTWARE, \$where=HTTP::IN_USER_AGENT_HEADER]);
    Intel::seen([\$indicator="ftp.vietnam852.com", \$indicator_type=Intel::DOMAIN, \$where=DNS::IN_REQUEST]);
    Intel::seen([\$indicator="www.example.com", \$indicator_type=Intel::DOMAIN, \$where=DNS::IN_REQUEST]);
    schedule 1sec { td_stop() };
    }
ZEEK
(cd "$work" && zeek "$work/intel.zeek" >/dev/null 2>&1 || true)
for v in nginxmysql.com 199.19.95.66 artex-pentest/1.0 ftp.vietnam852.com; do
  if grep -q "$v" "$work/intel.log" 2>/dev/null; then echo "intel hit: $v"; else echo "MISSING zeek intel hit $v"; fail=1; fi
done
if grep -q "www.example.com" "$work/intel.log" 2>/dev/null; then echo "FALSE POSITIVE intel hit www.example.com"; fail=1; fi

echo "== Suricata on real lab-captured ARTEX traffic"
# artex-norma-lab-sample.pcap is real ARTEX traffic captured in an isolated lab (2.12.x validation run):
# the Norma WebFetch tool fetching pages from a lab-owned target with its code-default user agent "norma/0.4".
realwork=$(mktemp -d)
cat suricata/artex.rules > "$realwork/all.rules"
suricata -k none -r tests/artex-norma-lab-sample.pcap -S "$realwork/all.rules" -l "$realwork" >/dev/null 2>&1
real_sids=$(grep -o '\[1:[0-9]*:' "$realwork/fast.log" 2>/dev/null | cut -d: -f2 | sort -u | tr '\n' ' ' || true)
echo "alerts on real capture: $real_sids"
if ! grep -q "\[1:3800087:" "$realwork/fast.log" 2>/dev/null; then echo "MISSING suricata sid 3800087 on real norma/0.4 capture"; fail=1; fi
rm -rf "$realwork"

echo "== Zeek user agent boundaries"
# An artex token inside a longer product name is not ARTEX. Suricata already leaves these quiet
# (smartex-agent/2.0, smartex-auth-pentest/1.0, smartex-reconcile/2.1).
uawork=$(mktemp -d)
python3 - "$uawork/ua.pcap" <<'PY'
import struct, sys

def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def frame(src, dst, sport, dport, seq, ack, flags, payload=b""):
    eth = bytes.fromhex("0200000000010200000000020800")
    total = 40 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0)
    pseudo = bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))) + struct.pack("!BBH", 0, 6, 20 + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    return eth + ip + tcp + payload

def session(cli, sport, ua):
    req = f"GET / HTTP/1.1\r\nHost: app.example.test\r\nUser-Agent: {ua}\r\nAccept: */*\r\n\r\n".encode()
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n" + b"ok"
    srv, c, s = "10.0.0.5", 1000, 5000
    pkts = [
        frame(cli, srv, sport, 80, c, 0, 0x02),
        frame(srv, cli, 80, sport, s, c + 1, 0x12),
        frame(cli, srv, sport, 80, c + 1, s + 1, 0x10),
        frame(cli, srv, sport, 80, c + 1, s + 1, 0x18, req),
    ]
    c2 = c + 1 + len(req)
    pkts.append(frame(srv, cli, 80, sport, s + 1, c2, 0x18, resp))
    s2 = s + 1 + len(resp)
    pkts += [
        frame(cli, srv, sport, 80, c2, s2, 0x11),
        frame(srv, cli, 80, sport, s2, c2 + 1, 0x11),
        frame(cli, srv, sport, 80, c2 + 1, s2 + 1, 0x10),
    ]
    return pkts

cases = [
    ("203.0.113.40", 40100, "artex-agent"),
    ("203.0.113.41", 40101, "artex-auth-pentest"),
    ("203.0.113.42", 40102, "Mozilla/5.0 (artex-recon)"),
    ("203.0.113.43", 40103, "artex-readonly/1.0"),
    ("203.0.113.44", 40104, "artex-canary-zz"),
    ("203.0.113.45", 40105, "Mozilla/5.0 artex-agent"),
    ("203.0.113.50", 40110, "smartex-agent/2.0"),
    ("203.0.113.51", 40111, "smartex-auth-pentest/1.0"),
    ("203.0.113.52", 40112, "smartex-reconcile/2.1"),
    ("203.0.113.53", 40113, "smartex-readonly/1.0"),
    ("203.0.113.54", 40114, "smartex-canary-abc"),
]
pkts = []
for cli, sport, ua in cases:
    pkts += session(cli, sport, ua)
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, p in enumerate(pkts):
        f.write(struct.pack("<IIII", 1795000000, i * 1000, len(p), len(p)))
        f.write(p)
PY
(cd "$uawork" && zeek -C -r ua.pcap "$OLDPWD/zeek/artex" >/dev/null)
ua_notice() { grep -v '^#' "$uawork/notice.log" 2>/dev/null | awk -F'\t' -v ip="$1" '$3 == ip && $11 == "ARTEX::User_Agent"' | wc -l | tr -d ' '; }
for ip in 203.0.113.40 203.0.113.41 203.0.113.42 203.0.113.43 203.0.113.44 203.0.113.45; do
  if [ "$(ua_notice "$ip")" != 1 ]; then echo "MISSING zeek user agent notice for $ip"; fail=1; fi
done
for ip in 203.0.113.50 203.0.113.51 203.0.113.52 203.0.113.53 203.0.113.54; do
  if [ "$(ua_notice "$ip")" != 0 ]; then echo "FALSE POSITIVE zeek user agent notice for a longer product name from $ip"; fail=1; fi
done
rm -rf "$uawork"

rm -rf "$work"
if [ "$fail" -eq 0 ]; then echo "PASS"; else echo "FAIL"; exit 1; fi
