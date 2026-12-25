"""下发执行器：连接 → 取现网配置 → diff → 备份 → 下发 → 保存 → 回读验证。

单台设备失败不影响其他设备；每台都有独立的完整日志和数据。
"""
from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional

from . import render, safety

SHOW_RUNNING = {
    "huawei": "display current-configuration",
    "huawei_vrpv8": "display current-configuration",
    "hp_comware": "display current-configuration",
    "ruijie_os": "show running-config",
}

_BACKUP_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "backups")


def _connect(dev: dict, cfg: dict):
    from netmiko import ConnectHandler
    creds = cfg.get("credentials", {})
    return ConnectHandler(
        device_type=dev["device_type"],
        host=dev["ip"],
        port=int(creds.get("port", 22)),
        username=creds.get("username", ""),
        password=creds.get("password", ""),
        timeout=30,
        conn_timeout=20,
        banner_timeout=25,
        auth_timeout=25,
        fast_cli=False,
    )


def _save_config(conn, driver: str) -> str:
    """三家保存命令和交互完全不同，这里逐个处理，避免"下发成功但重启丢配置"。"""
    try:
        if driver in ("huawei", "huawei_vrpv8"):
            out = conn.send_command_timing("save", strip_prompt=False, strip_command=False)
            if "?" in out or "Y/N" in out or "y/n" in out.upper():
                out += conn.send_command_timing("y", strip_prompt=False, strip_command=False)
            return out
        if driver == "hp_comware":
            return conn.send_command_timing("save force")
        if driver == "ruijie_os":
            return conn.send_command_timing("write")
    except Exception as exc:  # noqa: BLE001
        return f"<save failed: {exc}>"
    return ""


def _backup(dev: dict, running: str) -> str:
    os.makedirs(_BACKUP_DIR, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(_BACKUP_DIR, f"{dev['ip']}_{ts}.cfg")
    with open(path, "w", encoding="utf-8") as f:
        f.write(running or "")
    return path


def onboard_one(dev: dict, cfg: dict, apply: bool = False) -> Dict[str, object]:
    """单台设备纳管。apply=False 时只做预检（连上去看 diff，不改任何东西）。"""
    ip = dev.get("ip", "?")
    driver = dev.get("device_type", "")
    result: Dict[str, object] = {
        "ip": ip, "vendor": dev.get("vendor", ""), "model": dev.get("model", ""),
        "device_type": driver, "status": "", "detail": "", "diff": {},
        "backup": "", "verify": "", "started": time.strftime("%H:%M:%S"),
    }

    if driver not in SHOW_RUNNING:
        result.update(status="skipped", detail=f"未识别的设备驱动: {driver!r}")
        return result

    try:
        commands = render.render(dev, cfg)
        safety.check(commands)
    except safety.SafetyError as exc:
        result.update(status="blocked", detail=str(exc))
        return result
    except Exception as exc:  # noqa: BLE001
        result.update(status="failed", detail=f"配置渲染失败: {exc}")
        return result

    conn = None
    try:
        conn = _connect(dev, cfg)
        running = conn.send_command(SHOW_RUNNING[driver], read_timeout=90)
        d = safety.diff(commands, running)
        result["diff"] = d

        if not apply:
            result.update(status="planned", detail=safety.summary(d))
            return result

        backup_path = _backup(dev, running)
        result["backup"] = backup_path

        conn.send_config_set(commands, cmd_verify=False, read_timeout=120)
        save_out = _save_config(conn, driver)
        result["save_output"] = save_out.strip()[:300]

        after = conn.send_command(SHOW_RUNNING[driver], read_timeout=90)
        hostname = render.build_vars(dev, cfg)["hostname"]
        ok = hostname in after
        result["verify"] = "通过" if ok else "未通过（回读未发现 hostname）"
        result.update(status="applied" if ok else "applied_unverified",
                      detail=safety.summary(d))
        return result
    except Exception as exc:  # noqa: BLE001
        result.update(status="failed", detail=f"{type(exc).__name__}: {exc}")
        return result
    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass


def onboard_many(devices: List[dict], cfg: dict, apply: bool = False,
                 workers: int = 8,
                 progress: Optional[Callable[[dict], None]] = None) -> List[dict]:
    results: List[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(onboard_one, d, cfg, apply): d for d in devices}
        for fut in as_completed(futures):
            try:
                r = fut.result()
            except Exception as exc:  # noqa: BLE001
                r = {"ip": futures[fut].get("ip"), "status": "failed",
                     "detail": f"线程异常: {exc}"}
            results.append(r)
            if progress:
                progress(r)
    results.sort(key=lambda x: str(x.get("ip")))
    return results
