"""Hourly check of public free V2Ray / Hysteria2 / TUIC lists.

Downloads the lists the MyVPN app uses, converts every link to a sing-box outbound, runs them
through sing-box in batches and keeps only the ones that really load a page. Writes:
  alive.txt          working links, fastest first (plain text, one per line)
  alive-top100.txt   the 100 fastest
  alive-base64.txt   same as alive.txt, base64 (for apps that want a subscription)
  stats.json         counts per source and when the check ran

Note: GitHub's servers are outside Iran. A server that passes here is alive, but filtering can
still block it in Iran; the app tests again on the phone's own network.
"""
import base64, concurrent.futures as cf, json, os, re, subprocess, sys, time, urllib.parse, urllib.request

SB = sys.argv[1] if len(sys.argv) > 1 else "sing-box"
SOURCES = {
    "openray-ir": "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/iran_top100_checked.txt",
    "openray-mci": "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/mci_top100.txt",
    "openray-mtn": "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/irancell_top100.txt",
    "openray-tci": "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/tci_top100.txt",
    "au1rxx": "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "proxycollector": "https://raw.githubusercontent.com/Use4Free/ProxyCollector/master/sub/proxies.txt",
    "mahsa-mci": "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mci/sub_1.txt",
    "mahsa-mtn": "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_1.txt",
    "openray-hy2": "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/kind/hysteria2.txt",
    "10ium-fast": "https://raw.githubusercontent.com/10ium/free-config/main/HighSpeed.txt",
    "barry-1": "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "matin": "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "openproxylist": "https://openproxylist.com/v2ray/rawlist/text",
}
PER_SOURCE = 600
MAX_TOTAL = 4000
CHUNK = 150
BASE_PORT = 30000
TEST_URLS = ["https://www.gstatic.com/generate_204", "http://cp.cloudflare.com/"]


def get(url, t=30):
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.9"})
    with urllib.request.urlopen(req, timeout=t) as r:
        return r.read().decode("utf-8", "ignore")


def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def links_of(body):
    text = body.strip()
    if "://" not in text:
        try:
            text = b64(text)
        except Exception:
            return []
    return [l.strip() for l in text.splitlines() if re.match(r"^(vless|vmess|trojan|ss|hysteria2|hy2|tuic)://", l.strip(), re.I)]


# ---------------------------------------------------------------- link -> sing-box outbound
def tls_block(q, host, sec):
    sni = q.get("sni") or q.get("peer") or (q.get("host") or "").split(",")[0] or host
    fp = q.get("fp") or "chrome"
    t = {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}}
    if sec == "reality":
        t["reality"] = {"enabled": True, "public_key": q.get("pbk", ""), "short_id": q.get("sid", "")}
    else:
        t["insecure"] = q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true")
        if q.get("alpn"):
            t["alpn"] = [a for a in q["alpn"].split(",") if a]
    return t


def transport(net, q, host):
    if net in ("tcp", "", "raw"):
        if q.get("headerType") == "http":
            return False
        return None
    if net == "ws":
        path = q.get("path") or "/"
        t = {"type": "ws"}
        m = re.search(r"[?&]ed=(\d+)", path)
        if m:
            t["max_early_data"] = int(m.group(1)); t["early_data_header_name"] = "Sec-WebSocket-Protocol"
            path = path.replace(m.group(0), "") or "/"
        t["path"] = path
        if q.get("host"):
            t["headers"] = {"Host": q["host"]}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": q.get("serviceName") or q.get("path") or ""}
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": q.get("path") or "/"}
        if q.get("host"):
            t["host"] = q["host"]
        return t
    return False  # xhttp, kcp, quic: not in sing-box


def hostport(hp):
    u = urllib.parse.urlsplit("x://" + hp)
    return u.hostname, u.port


def convert(link):
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            js = json.loads(b64(link[8:].split("#")[0]))
            host, port = js.get("add"), int(js.get("port"))
            net = (js.get("net") or "tcp").lower()
            q = {"host": js.get("host", ""), "path": js.get("path", ""), "serviceName": js.get("path", ""),
                 "sni": js.get("sni", ""), "alpn": js.get("alpn", ""), "fp": js.get("fp", ""), "headerType": js.get("type", "")}
            q = {k: v for k, v in q.items() if v}
            ob = {"type": "vmess", "server": host, "server_port": port, "uuid": js["id"],
                  "alter_id": int(js.get("aid") or 0), "security": js.get("scy") or "auto"}
            sec = (js.get("tls") or "").lower()
            if sec == "tls":
                ob["tls"] = tls_block(q, host, "tls")
        elif scheme in ("vless", "trojan"):
            u = urllib.parse.urlsplit(link)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            host, port = u.hostname, u.port
            user = urllib.parse.unquote(u.username or "")
            if not user:
                return None
            net = (q.get("type") or "tcp").lower()
            sec = (q.get("security") or ("tls" if scheme == "trojan" else "none")).lower()
            if scheme == "vless":
                ob = {"type": "vless", "server": host, "server_port": port, "uuid": user, "packet_encoding": "xudp"}
                if q.get("flow") == "xtls-rprx-vision":
                    ob["flow"] = "xtls-rprx-vision"
            else:
                ob = {"type": "trojan", "server": host, "server_port": port, "password": user}
            if sec in ("tls", "reality"):
                ob["tls"] = tls_block(q, host, sec)
        elif scheme == "ss":
            body = link[5:].split("#")[0].split("?")[0].rstrip("/")
            if "@" in body:
                ui, hp = body.rsplit("@", 1)
                dec = urllib.parse.unquote(ui) if ":" in urllib.parse.unquote(ui) else b64(ui)
            else:
                dec = b64(body); dec, hp = dec.rsplit("@", 1)
            method, pw = dec.split(":", 1)
            host, port = hostport(hp)
            ob = {"type": "shadowsocks", "server": host, "server_port": port, "method": method, "password": pw}
            net, q = "tcp", {}
        elif scheme in ("hysteria2", "hy2"):
            u = urllib.parse.urlsplit(link.replace("hy2://", "hysteria2://", 1))
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            host, port = u.hostname, u.port or 443
            auth = urllib.parse.unquote(u.netloc.rsplit("@", 1)[0]) if "@" in u.netloc else ""
            ob = {"type": "hysteria2", "server": host, "server_port": port, "password": auth,
                  "tls": {"enabled": True, "server_name": q.get("sni") or host,
                          "insecure": q.get("insecure") == "1" or q.get("allowInsecure") == "1", "alpn": ["h3"]}}
            if q.get("obfs") and q["obfs"] != "none":
                ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
            net = "udp"
        elif scheme == "tuic":
            u = urllib.parse.urlsplit(link)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            cred = urllib.parse.unquote(u.netloc.rsplit("@", 1)[0])
            ob = {"type": "tuic", "server": u.hostname, "server_port": u.port, "uuid": cred.split(":")[0],
                  "password": cred.split(":", 1)[1] if ":" in cred else "",
                  "congestion_control": q.get("congestion_control", "bbr"), "udp_relay_mode": q.get("udp_relay_mode", "native"),
                  "tls": {"enabled": True, "server_name": q.get("sni") or u.hostname,
                          "insecure": q.get("allow_insecure") == "1" or q.get("insecure") == "1",
                          "alpn": [a for a in (q.get("alpn") or "h3").split(",") if a]}}
            net = "udp"
        else:
            return None
        if not ob.get("server") or not ob.get("server_port"):
            return None
        if net != "udp":
            t = transport(net, q, ob["server"])
            if t is False:
                return None
            if t:
                ob["transport"] = t
        return ob
    except Exception:
        return None


def key_of(ob):
    return (ob["type"], ob["server"], ob["server_port"], ob.get("uuid") or ob.get("password"),
            json.dumps(ob.get("transport"), sort_keys=True))


# ---------------------------------------------------------------- testing
DNS = {"servers": [{"type": "udp", "tag": "dns", "server": "8.8.8.8"}], "final": "dns"}


def batch_cfg(obs, base):
    ins, outs, rules = [], [], []
    for i, ob in enumerate(obs):
        ins.append({"type": "mixed", "tag": f"i{i}", "listen": "127.0.0.1", "listen_port": base + i})
        outs.append(dict(ob, tag=f"o{i}"))
        rules.append({"inbound": [f"i{i}"], "outbound": f"o{i}"})
    outs.append({"type": "direct", "tag": "direct"})
    return {"log": {"level": "error"}, "dns": DNS, "inbounds": ins, "outbounds": outs,
            "route": {"rules": rules, "final": "direct", "default_domain_resolver": {"server": "dns"}}}


def valid(obs):
    with open("/tmp/chk.json", "w") as f:
        json.dump(batch_cfg(obs, BASE_PORT), f)
    return subprocess.run([SB, "check", "-c", "/tmp/chk.json"], capture_output=True).returncode == 0


def valid_subset(obs):
    """Drop the configs sing-box refuses (one bad config breaks a whole batch)."""
    if not obs or valid(obs):
        return obs
    if len(obs) == 1:
        return []
    h = len(obs) // 2
    return valid_subset(obs[:h]) + valid_subset(obs[h:])


def curl(port, url):
    t0 = time.time()
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "8",
                        "--socks5-hostname", f"127.0.0.1:{port}", url], capture_output=True, text=True)
    ok = r.stdout.strip() in ("200", "204")
    return int((time.time() - t0) * 1000) if ok else -1


def test_chunk(obs):
    obs = valid_subset(obs)
    if not obs:
        return []
    with open("/tmp/run.json", "w") as f:
        json.dump(batch_cfg(obs, BASE_PORT), f)
    p = subprocess.Popen([SB, "run", "-c", "/tmp/run.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    try:
        with cf.ThreadPoolExecutor(96) as ex:
            first = list(ex.map(lambda i: curl(BASE_PORT + i, TEST_URLS[0]), range(len(obs))))
            # Confirm with a second address so one lucky answer doesn't count.
            idx = [i for i, d in enumerate(first) if d > 0]
            second = dict(zip(idx, ex.map(lambda i: curl(BASE_PORT + i, TEST_URLS[1]), idx)))
    finally:
        p.terminate()
        try:
            p.wait(5)
        except Exception:
            p.kill()
    return [(obs[i], min(first[i], second[i])) for i in idx if second.get(i, -1) > 0]


def main():
    started = time.time()
    stats = {"sources": {}}
    seen, items = set(), []  # (link, outbound, source)
    for sid, url in SOURCES.items():
        try:
            ls = links_of(get(url))
        except Exception as e:
            stats["sources"][sid] = {"error": str(e)[:80]}
            continue
        n = 0
        for l in ls[:PER_SOURCE * 3]:
            ob = convert(l)
            if not ob:
                continue
            k = key_of(ob)
            if k in seen:
                continue
            seen.add(k); items.append((l, ob, sid)); n += 1
            if n >= PER_SOURCE:
                break
        stats["sources"][sid] = {"links": len(ls), "usable": n}
        print(f"{sid}: {len(ls)} links, {n} usable", flush=True)
    items = items[:MAX_TOTAL]
    alive = []
    for c in range(0, len(items), CHUNK):
        chunk = items[c:c + CHUNK]
        res = test_chunk([ob for _, ob, _ in chunk])
        ok = {id(ob): d for ob, d in res}
        for l, ob, sid in chunk:
            # valid_subset keeps the same dict objects, so identity matches
            if id(ob) in ok:
                alive.append((ok[id(ob)], l, sid))
        print(f"tested {min(c + CHUNK, len(items))}/{len(items)} · alive {len(alive)}", flush=True)
    alive.sort()
    for _, _, sid in alive:
        stats["sources"][sid]["alive"] = stats["sources"][sid].get("alive", 0) + 1
    links = [l for _, l, _ in alive]
    open("alive.txt", "w").write("\n".join(links) + "\n")
    open("alive-top100.txt", "w").write("\n".join(links[:100]) + "\n")
    open("alive-base64.txt", "w").write(base64.b64encode("\n".join(links).encode()).decode() + "\n")
    stats.update({"checked_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "tested": len(items),
                  "alive": len(links), "seconds": int(time.time() - started)})
    json.dump(stats, open("stats.json", "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in stats.items() if k != "sources"}))


if __name__ == "__main__":
    main()
