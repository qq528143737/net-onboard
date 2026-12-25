from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata
from typing import List

from . import config, discovery, executor, fingerprint, inventory, netinfo, render, safety

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
DISCOVERED = os.path.join(DATA, "discovered.json")


def _w(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in str(s))


def _pad(s: str, width: int) -> str:
    s = str(s)
    return s + " " * max(0, width - _w(s))


def _table(rows: List[List[str]], headers: List[str]) -> str:
    widths = [_w(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], _w(c))
    out = ["  ".join(_pad(h, widths[i]) for i, h in enumerate(headers))]
    out.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for r in rows:
        out.append("  ".join(_pad(c, widths[i]) for i, c in enumerate(r)))
    return "\n".join(out)


def _load_cfg(args) -> dict:
    path = args.config
    if not os.path.isabs(path):
        path = os.path.join(ROOT, path)
    return config.load(path)


# ---------------- netinfo ----------------
def cmd_netinfo(args) -> int:
    cfg = _load_cfg(args)
    nets = netinfo.local_networks()
    if not nets:
        print("未发现活动 IPv4 网卡")
        return 1
    print("本机网络环境")
    print(_table(
        [[n[0], n[1], f"/{n[2]}", str(n[3])] for n in nets],
        ["网卡", "IP", "前缀", "网段"]))
    print(f"\n默认网关: {netinfo.default_gateway() or '(无)'}")
    subnets = netinfo.resolve_subnets(cfg["scan"]["subnets"])
    print("发现范围: " + (", ".join(str(s) for s in subnets) if subnets else "(空)"))
    print(f"配置里的 scan.subnets = {cfg['scan']['subnets']}")
    return 0


# ---------------- scan ----------------
def cmd_scan(args) -> int:
    cfg = _load_cfg(args)
    spec = args.subnet if args.subnet else cfg["scan"]["subnets"]
    subnets = netinfo.resolve_subnets(spec)
    if not subnets:
        print("没有可扫描的网段，请检查 config.yaml 的 scan.subnets")
        return 1

    total = sum(n.num_addresses for n in subnets)
    print(f"扫描范围: {', '.join(str(s) for s in subnets)}（约 {total} 个地址，"
          f"并发 {cfg['scan']['workers']}）")

    raw = discovery.scan(subnets, cfg["scan"], skip_ips=netinfo.self_ips())
    print(f"存活且有管理端口的主机: {len(raw)} 个")

    known = inventory.known_macs()
    devices = []
    for d in raw:
        try:
            enriched = fingerprint.identify(d, cfg["snmp"], cfg["credentials"],
                                            allow_login=args.login)
        except Exception as exc:  # noqa: BLE001
            enriched = dict(d, vendor="", device_type="", model="", os_version="",
                            display="", confidence="none", evidence=f"识别异常: {exc}")
        enriched["is_new"] = (not enriched.get("mac")) or (
            enriched.get("mac", "").lower() not in known)
        devices.append(enriched)

    if devices:
        print()
        print(_table(
            [[d["ip"], d.get("mac", ""),
              ",".join(str(p) for p in d.get("open_ports", [])) or "-",
              d.get("display") or "-", d.get("model") or "-",
              d.get("os_version") or "-", d.get("device_type") or "-",
              d.get("confidence", ""), "新" if d["is_new"] else "已建档"]
             for d in devices],
            ["IP", "MAC", "开放端口", "厂商", "型号", "系统版本", "驱动", "置信度", "状态"]))
        weak = [d for d in devices if not d.get("device_type")]
        if weak:
            print(f"\n其中 {len(weak)} 个未能识别厂商（可能非网络设备，或 SNMP/SSH 未开放）")
    else:
        print("\n没有发现带 22/23/161 管理端口的主机。")
        print("可能原因：设备不在本网段、跨了三层/防火墙、端口被 ACL 拦、"
              "或本机在 Wi-Fi 而设备在有线管理网。")

    os.makedirs(DATA, exist_ok=True)
    if not args.no_save:
        with open(DISCOVERED, "w", encoding="utf-8") as f:
            json.dump(devices, f, ensure_ascii=False, indent=2)
        print(f"\n结果已写入 {DISCOVERED}")
    return 0


# ---------------- plan ----------------
def cmd_plan(args) -> int:
    cfg = _load_cfg(args)
    path = args.input or DISCOVERED
    if not os.path.isfile(path):
        print(f"找不到 {path}，先跑 scan")
        return 1
    with open(path, "r", encoding="utf-8") as f:
        devices = json.load(f)

    usable = [d for d in devices if d.get("device_type")]
    print(f"待预检设备: {len(usable)} 台（共 {len(devices)} 条发现记录）\n")
    for d in usable:
        print("=" * 68)
        print(f"{d['ip']}  {d.get('display','')} {d.get('model','')} "
              f"[{d.get('device_type')}]")
        try:
            cmds = render.render(d, cfg)
            safety.check(cmds)
        except safety.SafetyError as exc:
            print(f"  !! 安全拦截: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001
            print(f"  !! 渲染失败: {exc}")
            continue
        echo = [d["ip"], d.get("mac", ""), len(cmds)]
        for line in cmds:
            print("   " + line)
        print(f"  -> 共 {len(cmds)} 行命令")
    return 0


# ---------------- onboard ----------------
def cmd_onboard(args) -> int:
    cfg = _load_cfg(args)
    path = args.input or DISCOVERED
    if not os.path.isfile(path):
        print(f"找不到 {path}，先跑 scan")
        return 1
    with open(path, "r", encoding="utf-8") as f:
        devices = json.load(f)
    devices = [d for d in devices if d.get("device_type")]
    if args.limit:
        devices = devices[: args.limit]

    cap = int(cfg["safety"]["max_devices_per_run"])
    if len(devices) > cap:
        print(f"待处理 {len(devices)} 台，超过 safety.max_devices_per_run={cap}，"
              f"请用 --limit 分批")
        return 1

    mode = "下发" if args.apply else "预检（不改配置）"
    print(f"目标 {len(devices)} 台设备，模式: {mode}\n")
    if args.apply and cfg["safety"].get("require_confirm", True) and not args.yes:
        ans = input(f"确认对以上设备下发基线配置？输入 yes 继续: ").strip().lower()
        if ans != "yes":
            print("已取消")
            return 1

    def _progress(r: dict) -> None:
        print(f"  {r.get('ip','?'):<16} {r.get('status',''):<18} {r.get('detail','')}")

    results = executor.onboard_many(devices, cfg, apply=args.apply,
                                    workers=args.workers, progress=_progress)

    print()
    print(_table(
        [[r.get("ip", ""), r.get("status", ""), r.get("verify", "-"),
          (r.get("backup") or "-").split(os.sep)[-1], str(r.get("detail", ""))[:40]]
         for r in results],
        ["IP", "状态", "回读验证", "备份文件", "说明"]))

    out = os.path.join(DATA, f"result-{__import__('time').strftime('%Y%m%d-%H%M%S')}.json")
    os.makedirs(DATA, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print(f"\n明细已写入 {out}")

    applied = [r for r in results if r.get("status") == "applied"]
    if applied and args.apply:
        upsert_items = []
        for r in applied:
            src = next((d for d in devices if d["ip"] == r["ip"]), {})
            upsert_items.append({**src, "onboarded_at": __import__("time").strftime(
                "%Y-%m-%d %H:%M:%S")})
        added = inventory.upsert(upsert_items)
        print(f"台账已更新：新增 {added} 台，路径 data/inventory.json")
        msg = inventory.netbox_upsert(upsert_items, cfg.get("netbox", {}))
        if msg:
            print(f"NetBox 同步: {msg}")
    return 0


# ---------------- selftest ----------------
def cmd_selftest(args) -> int:
    """不接设备，用真实型号的回显样本验证指纹解析逻辑。"""
    fix = os.path.join(DATA, "fixtures")
    if not os.path.isdir(fix):
        print("缺少 data/fixtures")
        return 1
    rows = []
    for name in sorted(os.listdir(fix)):
        if not name.lower().endswith(".txt"):
            continue
        with open(os.path.join(fix, name), "r", encoding="utf-8") as f:
            text = f.read()
        hit = fingerprint.vendor_from_text(text)
        driver = hit[0] if hit else "?"
        model, version = fingerprint.parse_model(driver, text)
        rows.append([name, driver, model or "-", version or "-"])
    print(_table(rows, ["样本", "识别驱动", "型号", "系统版本"]))
    return 0


# ---------------- web ----------------
# ---------------- probe ----------------
def cmd_probe(args) -> int:
    """单机体检：Ping / 端口 / SNMP / 厂商型号，接真机前的第一步。"""
    from . import discovery, fingerprint, snmp

    cfg = config.load(args.config)
    comm = (args.community
            or cfg.get("snmp", {}).get("community")
            or (cfg.get("snmp", {}).get("communities") or ["public"])[0])
    tmo = float(cfg.get("scan", {}).get("timeout", 0.6))

    for ip in args.ips:
        print(f"\n{'=' * 58}\n目标: {ip}\n{'=' * 58}")
        alive = discovery.icmp_alive(ip)
        print(f"  ICMP ping      : {'通' if alive else '不通（部分设备禁 ping，继续探测端口）'}")

        ports = discovery.tcp_probe(ip, [22, 23, 161, 80, 443], tmo)
        if ports:
            print(f"  开放端口        : {', '.join(str(p) for p in sorted(ports))}")
        else:
            print("  开放端口        : 全不通 —— 检查网线/网段/VLAN/防火墙")

        f = snmp.facts(ip, comm)
        if f["snmp_reachable"]:
            print(f"  SNMP ({comm})     : 通")
            print(f"    sysObjectID  : {f['sys_objectid']}")
            print(f"    sysName      : {f['sys_name']}")
            print(f"    sysDescr     : {(f['sys_descr'] or '')[:110]}")
        else:
            print(f"  SNMP ({comm})     : 不通 —— 设备上需执行 snmp-agent / snmp-server community")

        banner = ports.get(22, "")
        if banner:
            print(f"  SSH banner     : {banner.strip()[:90]}")

        v = fingerprint.vendor_from_oid(f.get("sys_objectid"))
        if not v:
            hit = fingerprint.vendor_from_text(banner, f.get("sys_descr"))
            if hit:
                v = {"vendor": hit[0], "device_type": hit[0], "display": hit[0]}
        if v:
            dt = v.get("device_type", "")
            model, ver = fingerprint.parse_model(dt, f.get("sys_descr"), banner)
            print(f"  识别结果        : {v.get('display') or v.get('vendor', '')} / {dt}")
            print(f"  型号 / 版本     : {model or '未解析'} / {ver or '未解析'}")
            print("  结论            : 可纳管，把账号填进「环境与账号设置」后即可扫描/预检")
        else:
            print("  识别结果        : 未识别")
            print("  结论            : 先把 SNMP 或 SSH 开起来，再跑一次 probe")
    return 0


def cmd_web(args) -> int:
    import threading
    import webbrowser

    import uvicorn

    from .webapp import app as web_app

    host, port = args.host, args.port
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}"
    print(f"NetOnboard Web 已启动: {url}")
    print("按 Ctrl+C 停止")
    if getattr(args, "open", False):
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    try:
        uvicorn.run(web_app, host=host, port=port, log_level="warning")
    except OSError as exc:
        print(f"\n启动失败：端口 {port} 无法绑定（{exc}）。"
              f"\n可能已有一个实例在运行，直接访问 {url} 即可；"
              f"\n或换端口：python -m netonboard web --port 8001")
        return 1
    return 0


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netonboard",
                                 description="交换机/路由器自动识别与纳管（L1：已有管理 IP）")
    ap.add_argument("-c", "--config", default="config.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("netinfo", help="查看本机网络环境与发现范围")
    p.set_defaults(func=cmd_netinfo)

    p = sub.add_parser("scan", help="发现并识别设备")
    p.add_argument("--subnet", action="append", help="临时指定网段，可重复")
    p.add_argument("--login", action="store_true", help="允许用 SSHDetect 登录探测（慢）")
    p.add_argument("--no-save", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("plan", help="离线渲染配置并做安全预检")
    p.add_argument("--input", help="发现结果 JSON 路径")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("onboard", help="预检或下发基线配置")
    p.add_argument("--input", help="发现结果 JSON 路径")
    p.add_argument("--apply", action="store_true", help="真的下发（默认只预检）")
    p.add_argument("--yes", action="store_true", help="跳过交互确认")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--workers", type=int, default=8)
    p.set_defaults(func=cmd_onboard)

    p = sub.add_parser("probe", help="单机体检：ping/端口/SNMP/厂商型号（接真机第一步）")
    p.add_argument("ips", nargs="+", help="设备管理 IP，可写多个")
    p.add_argument("--community", help="SNMP 团体名，默认取 config.yaml")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("selftest", help="用样本回显验证指纹解析")
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("web", help="启动 Web 界面")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    p.set_defaults(func=cmd_web)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
