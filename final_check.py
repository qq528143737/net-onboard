"""交付前回归：CLI 自测 + Web 接口全链路（服务需已在 8000 端口运行）。"""
import json
import subprocess
import sys
import time
import urllib.request

BASE = "http://127.0.0.1:8000"


def req(path, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method,
                               headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=180) as resp:
        raw = resp.read()
        try:
            return json.loads(raw)
        except Exception:
            return raw.decode("utf-8", "replace")


def wait(jid, limit=120):
    st = {}
    for _ in range(limit):
        time.sleep(1)
        st = req(f"/api/jobs/{jid}")
        if st.get("state") in ("done", "error", "failed"):
            return st
    return st


print("== 1. CLI selftest ==")
p = subprocess.run([sys.executable, "-X", "utf8", "-m", "netonboard", "selftest"],
                   capture_output=True, text=True, cwd=".")
print(((p.stdout or "") + (p.stderr or "")).strip()[-700:])

print("\n== 2. Web env ==")
env = req("/api/env")
print("网段:", env["subnets"], "网关:", env["gateway"], "演示:", env["demo"],
      "凭证:", env["credential"]["username"], env["credential"]["source_label"])

print("\n== 3. 扫描 ==")
jid = req("/api/scan", "POST", {})["job_id"]
st = wait(jid)
print("state:", st["state"], "| 日志末 3 行:", st["logs"][-3:])

print("\n== 4. 设备 ==")
dev = req("/api/devices")
for d in dev["devices"]:
    print("  ", d["ip"], "|", d.get("display"), "|", d.get("device_type"),
          "|", d.get("model"), "| demo=", d.get("demo"))
print("未识别:", len(dev.get("unknown", [])), "演示模式:", dev.get("demo"))

ips = [d["ip"] for d in dev["devices"]]
print("\n== 5. 预览 ", ips[0], "==")
pv = req("/api/preview", "POST", {"ip": ips[0]})
d = pv.get("diff")
print("命令行数:", len(pv.get("commands", [])), "安全:", pv.get("safety_ok"),
      "diff 类型:", type(d).__name__, "diff 键:", list(d)[:6] if isinstance(d, dict) else str(d)[:80])

print("\n== 6. 批量预检 ==")
j1 = req("/api/onboard", "POST", {"ips": ips, "apply": False})["job_id"]
s1 = wait(j1)
print("state:", s1["state"], "| total:", s1["total"])

print("\n== 7. 批量下发 ==")
j2 = req("/api/onboard", "POST", {"ips": ips, "apply": True})["job_id"]
s2 = wait(j2)
print("state:", s2["state"], "| total:", s2["total"], "| 末行:", s2["logs"][-1])

print("\n== 8. 结果 ==")
for x in req("/api/results")["results"]:
    print("  ", x["ip"], x["status"], "|", x.get("verify"))

print("\n== 9. CSV ==")
csv = req("/api/report.csv")
lines = csv.strip().splitlines()
print(lines[0])
print("行数:", len(lines))
