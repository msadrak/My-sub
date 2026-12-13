#!/usr/bin/env python3
"""Rename every config in a V2Ray/Xray subscription to its server location.

Usage:
    pip install geoip2fast
    python relabel.py SUB_URL_OR_FILE [-o out.txt]

Writes out.txt (plain links) and out.b64.txt (base64, for clients that want it).
Domains are resolved with the system DNS; anything that can't be resolved,
or resolves to a private/poisoned address, is labelled "Unknown".
Cloudflare-fronted configs are labelled "Cloudflare CDN", because the
real server behind Cloudflare can't be located from the IP.
"""
import argparse, base64, ipaddress, json, socket, sys, urllib.request, warnings
from collections import Counter
from urllib.parse import urlsplit, quote

warnings.filterwarnings("ignore")
from geoip2fast import GeoIP2Fast

GEO = GeoIP2Fast(geoip2fast_data_file="geoip2fast-asn.dat.gz")
CDN_ASNS = {"CLOUDFLARENET": "Cloudflare CDN", "FASTLY": "Fastly CDN",
            "AKAMAI-AS": "Akamai CDN", "GCORE": "Gcore CDN"}


def b64d(s: str) -> bytes:
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s) if ("-" in s or "_" in s) else base64.b64decode(s)


def flag(cc: str) -> str:
    if len(cc) != 2 or not cc.isalpha():
        return "🏳"
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


_g6 = []
def _geo6():
    if not _g6:
        _g6.append(GeoIP2Fast(geoip2fast_data_file="geoip2fast-asn-ipv6.dat.gz"))
    return _g6[0]


_dns_cache = {}
def resolve(host: str):
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if host not in _dns_cache:
        try:
            _dns_cache[host] = socket.gethostbyname(host)
        except OSError:
            _dns_cache[host] = None
    return _dns_cache[host]


def locate(host: str):
    """Return (sort_key, label) for a host."""
    ip = resolve(host) if host else None
    if not ip:
        return "ZZ", "❔ Unknown"
    addr = ipaddress.ip_address(ip)
    if addr.is_private or addr.is_loopback or addr.is_reserved:
        return "ZZ", "❔ Unknown"
    if addr.version == 6:
        r = _geo6().lookup(ip)
    else:
        r = GEO.lookup(ip)
    r = r.to_dict() if hasattr(r, "to_dict") else dict(r)
    asn = (r.get("asn_name") or "").upper()
    for key, name in CDN_ASNS.items():
        if key in asn:
            return "ZY", "☁️ " + name
    cc = r.get("country_code") or ""
    if not cc or cc == "--":
        return "ZZ", "❔ Unknown"
    return cc, f"{flag(cc)} {r.get('country_name', cc)}"


def host_of(line: str, scheme: str):
    if scheme == "vmess":
        return json.loads(b64d(line[8:])).get("add")
    u = urlsplit(line)
    if u.hostname:
        return u.hostname
    if scheme == "ss":  # ss://BASE64(method:pass@host:port)#name
        d = b64d(line[5:].split("#")[0].split("?")[0]).decode()
        return d.rsplit("@", 1)[1].rsplit(":", 1)[0]
    return None


def rename(line: str, scheme: str, name: str) -> str:
    if scheme == "vmess":
        j = json.loads(b64d(line[8:]))
        j["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
    return line.split("#", 1)[0] + "#" + quote(name, safe="")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("-o", "--out", default="relabeled.txt")
    a = ap.parse_args()

    if a.src.startswith("http"):
        raw = urllib.request.urlopen(a.src, timeout=30).read().decode("utf-8", "ignore")
    else:
        raw = open(a.src, encoding="utf-8").read()
    if "://" not in raw:  # whole subscription is base64
        raw = b64d(raw).decode("utf-8", "ignore")

    items = []
    for line in raw.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        scheme = line.split("://", 1)[0].lower()
        try:
            key, label = locate(host_of(line, scheme))
        except Exception:
            key, label = "ZZ", "❔ Unknown"
        items.append((key, label, scheme, line))

    if not items:  # never overwrite a working sub with an empty one
        sys.exit("no configs found in source")

    items.sort(key=lambda t: (t[0], t[2]))  # group by country, then protocol
    seen = Counter()
    out = []
    for key, label, scheme, line in items:
        seen[label] += 1
        out.append(rename(line, scheme, f"{label} {seen[label]:02d} | {scheme}"))

    text = "\n".join(out) + "\n"
    open(a.out, "w", encoding="utf-8").write(text)
    b64 = a.out.rsplit(".", 1)[0] + ".b64.txt"
    open(b64, "w").write(base64.b64encode(text.encode()).decode())
    stats = Counter(lbl for _, lbl, _, _ in items)
    for lbl, n in stats.most_common():
        print(f"{n:4d}  {lbl}")
    print(f"\n{len(out)} configs -> {a.out}, {b64}")


if __name__ == "__main__":
    main()
