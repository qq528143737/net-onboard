"""Web 服务：把发现 → 识别 → 预检 → 下发 → 归档 串成一个界面。

设计取舍：
- 不用数据库，状态放内存 + data/*.json，单机自用足够
- 前端只用一个静态 HTML（内联 CSS/JS），无构建步骤
- 扫描/下发都是后台线程，前端轮询任务日志，避免请求超时
- 扫描不到设备时自动降级为演示数据，保证界面任何环境下都能走通
"""
from __future__ import annotations

import csv
import io
import json
import os
import time
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel

from . import (config, demo, discovery, executor, fingerprint, inventory, jobs,
               netinfo, render, safety)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
CONFIG_PATH = os.path.join(ROOT, "config.yaml")
INDEX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "index.html")
DISCOVERED = os.path.join(DATA, "discovered.json")

app = FastAPI(title="NetOnboard", docs_url="/api/docs")

STATE: Dict = {"devices": [], "demo": False, "results": [], "scanned_at": "",
               "unknown": []}


# ---------- 工具函数 ----------
def _cfg() -> dict:
    return config.load(CONFIG_PATH)


def _credential_state(cfg: dict) -> dict:
    env_user = os.environ.get("NETONBOARD_USER")
    env_pass = os.environ.get("NETONBOARD_PASS")
    pwd = cfg["credentials"].get("password") or ""
    if env_user or env_pass:
        source = "env"
    elif pwd and pwd not in ("CHANGE_ME", ""):
        source = "config"
    elif pwd:
        source = "placeholder"
    else:
        source = "empty"
    return {
        "username": cfg["credentials"].get("username", ""),
        "password_set": bool(pwd) and pwd != "CHANGE_ME",
        "password_masked": ("*" * 8) if pwd else "",
        "source": source,
        "source_label": {"env": "环境变量", "config": "配置文件",
                         "placeholder": "占位值（需修改）", "empty": "未设置"}[source],
    }


def _save_discovered(devices: List[dict]) -> None:
    os.makedirs(DATA, exist_ok=True)
    with open(DISCOVERED, "w", encoding="utf-8") as f:
        json.dump(devices, f, ensure_ascii=False, indent=2)


def _load_discovered() -> None:
    if STATE["devices"]:
        return
    if os.path.isfile(DISCOVERED):
        try:
            with open(DISCOVERED, "r", encoding="utf-8") as f:
                items = json.load(f)
            if items:
                STATE["devices"] = items
                STATE["demo"] = all(i.get("demo") for i in items)
                STATE["scanned_at"] = "（上次扫描结果）"
        except Exception:
            pass


def _find(ip: str) -> dict:
    for d in STATE["devices"]:
        if d.get("ip") == ip:
            return d
    raise HTTPException(404, f"未找到设备 {ip}")


# ---------- 页面 ----------
@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    with open(INDEX, "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())


# ---------- 环境 ----------
@app.get("/api/env")
def api_env() -> dict:
    cfg = _cfg()
    _load_discovered()
    nets = netinfo.local_networks()
    subnets = [str(s) for s in netinfo.resolve_subnets(cfg["scan"]["subnets"])]
    return {
        "interfaces": [{"name": n[0], "ip": n[1], "prefix": n[2], "network": str(n[3])}
                       for n in nets],
        "gateway": netinfo.default_gateway(),
        "subnets": subnets,
        "credential": _credential_state(cfg),
        "device_count": len(STATE["devices"]),
        "demo": STATE["demo"],
        "scanned_at": STATE["scanned_at"],
        "baseline": cfg["baseline"],
    }


# ---------- 扫描 ----------
class ScanReq(BaseModel):
    subnet: Optional[str] = None
    login: bool = False
    force_demo: bool = False


@app.post("/api/scan")
def api_scan(req: ScanReq) -> dict:
    cfg = _cfg()
    job = jobs.MANAGER.create("scan")

    def _run(job) -> None:
        if req.force_demo:
            job.log("按请求载入演示数据（三家虚拟设备）")
            STATE["devices"] = demo.load_demo_devices()
            STATE["unknown"] = []
            STATE["demo"] = True
            STATE["scanned_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            _save_discovered(STATE["devices"])
            job.log(f"演示设备 {len(STATE['devices'])} 台已就绪")
            job.result = {"count": len(STATE["devices"]), "demo": True}
            return

        spec = [req.subnet] if req.subnet else cfg["scan"]["subnets"]
        nets = netinfo.resolve_subnets(spec)
        if not nets:
            raise RuntimeError("没有可扫描的网段，请检查 scan.subnets 或手动指定")
        job.log(f"扫描范围: {', '.join(str(n) for n in nets)}，"
                f"并发 {cfg['scan']['workers']}，端口 {cfg['scan']['ports'] + cfg['scan'].get('extra_ports', [])}")

        raw = discovery.scan(nets, cfg["scan"], skip_ips=netinfo.self_ips())
        job.log(f"存活且有开放管理端口的主机: {len(raw)} 台")
        job.total = len(raw)

        known = inventory.known_macs()
        devices: List[dict] = []
        for d in raw:
            job.log(f"识别 {d['ip']} …")
            try:
                e = fingerprint.identify(d, cfg["snmp"], cfg["credentials"],
                                         allow_login=req.login)
            except Exception as exc:  # noqa: BLE001
                job.log(f"  {d['ip']} 识别异常: {exc}")
                e = dict(d, vendor="", device_type="", display="", model="",
                         os_version="", confidence="none", evidence=str(exc))
            e["is_new"] = (not e.get("mac")) or (e.get("mac", "").lower() not in known)
            devices.append(e)
            job.tick()
            if e.get("device_type"):
                job.log(f"  -> {e.get('display')} {e.get('model')} "
                        f"[{e['device_type']}] 置信度 {e.get('confidence')}")
            else:
                job.log("  -> 未识别出厂商（可能非网络设备，或 SNMP/SSH 未开放）")

        if not devices:
            job.log("本网段没有可纳管设备，自动切换为演示数据，界面流程保持可用")
            devices = demo.load_demo_devices()
            STATE["demo"] = True
            STATE["unknown"] = []
        else:
            identified = [d for d in devices if d.get("device_type")]
            unknown = [{"ip": d["ip"], "mac": d.get("mac", ""),
                        "open_ports": d.get("open_ports", [])}
                       for d in devices if not d.get("device_type")]
            if not identified:
                # 扫到了主机但一台都识别不出来（家用路由、打印机、禁了 SNMP 的终端…）
                # 这时界面会全空，没有可用价值，直接降级成演示数据
                job.log(f"扫到 {len(unknown)} 台主机，但没有一台能识别为可纳管设备")
                job.log("自动载入演示数据，保证界面流程可用（演示数据已标记，不写台账/备份）")
                devices = demo.load_demo_devices()
                STATE["demo"] = True
                STATE["unknown"] = unknown
            else:
                job.log(f"可纳管设备 {len(identified)} 台"
                        + (f"，另有 {len(unknown)} 台未识别主机" if unknown else ""))
                devices = identified
                STATE["demo"] = False
                STATE["unknown"] = unknown

        STATE["devices"] = devices
        STATE["scanned_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        _save_discovered(devices)
        job.result = {"count": len(devices), "demo": STATE["demo"]}

    jobs.MANAGER.submit(job, _run)
    return {"job_id": job.id}


@app.get("/api/jobs/{job_id}")
def api_job(job_id: str) -> dict:
    job = jobs.MANAGER.get(job_id)
    if not job:
        raise HTTPException(404, "任务不存在")
    return job.snapshot()


# ---------- 设备 ----------
@app.get("/api/devices")
def api_devices() -> dict:
    _load_discovered()
    return {"devices": STATE["devices"], "demo": STATE["demo"],
            "unknown": STATE.get("unknown", []), "scanned_at": STATE["scanned_at"]}


@app.post("/api/preview")
def api_preview(req: dict) -> dict:
    ip = req.get("ip", "")
    dev = _find(ip)
    cfg = _cfg()
    out = {"ip": ip, "commands": [], "safety_ok": True, "safety_error": "",
           "diff": {}, "vars": {}}
    if not dev.get("device_type"):
        out["safety_ok"] = False
        out["safety_error"] = "该设备未识别出厂商/驱动，无法生成配置"
        return out
    try:
        cmds = render.render(dev, cfg)
        safety.check(cmds)
        out["commands"] = cmds
        out["vars"] = render.build_vars(dev, cfg)
        if dev.get("demo"):
            out["diff"] = safety.diff(cmds, demo.FACTORY_CONFIG.get(dev["device_type"], ""))
            out["diff_source"] = "出厂态样本（演示）"
        elif req.get("with_diff"):
            res = executor.onboard_one(dev, cfg, apply=False)
            out["diff"] = res.get("diff", {})
            out["safety_error"] = res.get("detail", "") if res.get("status") == "failed" else ""
            out["diff_source"] = "现网配置（已连接）"
    except safety.SafetyError as exc:
        out["safety_ok"] = False
        out["safety_error"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        out["safety_ok"] = False
        out["safety_error"] = f"{type(exc).__name__}: {exc}"
    return out


# ---------- 下发 ----------
class OnboardReq(BaseModel):
    ips: List[str] = []
    apply: bool = False
    workers: int = 8


@app.post("/api/onboard")
def api_onboard(req: OnboardReq) -> dict:
    cfg = _cfg()
    targets = [d for d in STATE["devices"] if d.get("ip") in set(req.ips)]
    if not targets:
        raise HTTPException(400, "没有选中任何设备")
    if req.apply:
        cap = int(cfg["safety"]["max_devices_per_run"])
        if len(targets) > cap:
            raise HTTPException(400, f"超过单次上限 {cap} 台，请分批执行")

    job = jobs.MANAGER.create("onboard", total=len(targets))
    mode = "下发" if req.apply else "预检"

    def _run(job) -> None:
        job.log(f"{mode}开始，共 {len(targets)} 台"
                f"{'，含演示设备（模拟执行）' if any(t.get('demo') for t in targets) else ''}")
        results: List[dict] = []
        for dev in targets:
            ip = dev["ip"]
            if dev.get("demo"):
                r = demo.simulate_onboard(job, dev, cfg, req.apply)
            else:
                job.log(f"{ip} 连接并读取现网配置 …")
                r = executor.onboard_one(dev, cfg, apply=req.apply)
                job.log(f"{ip} {r.get('status')} {r.get('detail', '')}")
            results.append(r)
            job.tick()

        STATE["results"] = results
        applied = [r for r in results if r.get("status") == "applied"]
        if applied and req.apply:
            items = []
            for r in applied:
                src = next((d for d in targets if d["ip"] == r["ip"]), {})
                items.append({**src, "onboarded_at": time.strftime("%Y-%m-%d %H:%M:%S")})
            real = [i for i in items if not i.get("demo")]
            if real:
                added = inventory.upsert(real)
                job.log(f"台账更新：新增 {added} 台")
        job.log(f"{mode}结束：成功 "
                f"{len([r for r in results if r.get('status') in ('applied', 'planned')])} "
                f"/ {len(results)} 台")
        job.result = {"count": len(results), "applied": len(applied)}

    jobs.MANAGER.submit(job, _run)
    return {"job_id": job.id}


@app.get("/api/results")
def api_results() -> dict:
    return {"results": STATE["results"]}


@app.get("/api/report.csv")
def api_report() -> Response:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["IP", "厂商", "型号", "驱动", "状态", "回读验证", "备份文件", "说明", "演示数据"])
    for r in STATE["results"]:
        writer.writerow([r.get("ip", ""), r.get("vendor", ""), r.get("model", ""),
                         r.get("device_type", ""), r.get("status", ""),
                         r.get("verify", ""), r.get("backup", ""),
                         r.get("detail", ""), "是" if r.get("demo") else "否"])
    data = "\ufeff" + buf.getvalue()   # BOM，Excel 打开不乱码
    return Response(data.encode("utf-8"), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=netonboard-report.csv"})


# ---------- 配置 ----------
class ConfigReq(BaseModel):
    username: Optional[str] = None
    password: Optional[str] = None
    ntp_server: Optional[str] = None
    syslog_server: Optional[str] = None
    snmp_location: Optional[str] = None
    mgmt_vlan: Optional[int] = None
    admin_user: Optional[str] = None
    admin_password: Optional[str] = None
    domain_name: Optional[str] = None
    subnet: Optional[str] = None


@app.post("/api/config")
def api_config(req: ConfigReq) -> dict:
    cfg = _cfg()
    if req.username is not None:
        cfg["credentials"]["username"] = req.username
    if req.password is not None and req.password != "":
        cfg["credentials"]["password"] = req.password
    for key in ("ntp_server", "syslog_server", "snmp_location", "admin_user",
                "admin_password", "domain_name"):
        val = getattr(req, key)
        if val is not None and val != "":
            cfg["baseline"][key] = val
    if req.mgmt_vlan:
        cfg["baseline"]["mgmt_vlan"] = int(req.mgmt_vlan)
    if req.subnet is not None and req.subnet != "":
        cfg["scan"]["subnets"] = [req.subnet]
    config.dump(cfg, CONFIG_PATH)
    return {"ok": True, "saved_to": CONFIG_PATH}


@app.get("/api/health")
def api_health() -> dict:
    return {"ok": True, "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
