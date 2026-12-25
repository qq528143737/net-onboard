# NetOnboard — 交换机/路由器自动识别与纳管

面向 **华为 / H3C / 锐捷** 主流设备，解决"新设备上线自动纳管"（L1 形态：设备已能拿到管理 IP）。
一条命令完成：发现 → 指纹识别 → 基线生成 → 安全预检 → 下发 → 回读验证 → 建档备份。

## 已验证环境

- 本机：Windows / Python 3.13.16 / netmiko 4.8.0
- 发现范围：`192.168.2.0/24`（WLAN 192.168.2.222，网关 192.168.2.1）
- 实测：扫描到网关（仅开 80，无 SNMP/SSH，判定为不可纳管设备）
- 三家模板渲染、安全闸门、不可达设备失败处理均已跑通

## 目录结构

```
net-onboard/
├─ config.yaml                  # 全部参数（已按本机环境预填）
├─ requirements.txt
├─ netonboard/
│  ├─ netinfo.py                # 本机网段探测（psutil，无本地化解析问题）
│  ├─ snmp.py                   # 纯标准库 SNMPv2c 客户端，读 sysObjectID
│  ├─ discovery.py              # ARP + ICMP + 端口探测
│  ├─ fingerprint.py            # 三级识别：sysObjectID → 文本特征 → SSHDetect
│  ├─ render.py                 # Jinja2 渲染，按驱动选模板
│  ├─ safety.py                 # 危险命令拦截 + 配置 diff
│  ├─ executor.py               # 连接/备份/下发/保存/回读，并发隔离失败
│  ├─ inventory.py              # 台账（JSON 兜底 + 可选 NetBox）
│  ├─ cli.py                    # 命令行入口（含 web 子命令）
│  ├─ jobs.py                   # 后台任务线程 + 环形日志缓冲（Web 用）
│  ├─ demo.py                   # 无真机时的三厂商虚拟设备与模拟下发
│  ├─ webapp.py                 # FastAPI 后端
│  ├─ web/index.html            # 单文件前端（内联 CSS/JS，无构建步骤）
│  └─ templates/                # huawei.j2 / h3c.j2 / ruijie.j2
└─ data/
   ├─ oid_vendors.json          # sysObjectID 厂商映射表（核心资产，需持续补充）
   ├─ fixtures/                 # 三家真实回显样本，用于离线自测
   ├─ discovered-demo.json      # 三厂商演示数据
   ├─ discovered.json           # 最近一次真实扫描结果
   └─ backups/                  # 下发前的配置快照
```

## 安装

```powershell
cd net-onboard
pip install -r requirements.txt
```

## 命令行四条命令（脚本化/排障用）

```powershell
# 1. 看本机在哪个网段，发现范围对不对
python -m netonboard netinfo

# 1.5 接真机第一步：单机体检（ping / 端口 / SNMP / 厂商型号），会直接告诉你下一步该修什么
python -m netonboard probe 192.168.2.11

# 2. 发现 + 识别（--login 会用 SSHDetect 真登录一遍，更准但慢）
python -m netonboard scan
python -m netonboard scan --subnet 10.0.0.0/24 --login

# 3. 离线渲染配置并做安全预检（不碰设备）
python -m netonboard plan --input data/discovered-demo.json

# 4. 预检（连上去看 diff，不改任何东西）；加 --apply 才真正下发
python -m netonboard onboard
python -m netonboard onboard --apply --limit 10
```

下发流程内置四道保护：**安全闸门拦截危险命令 → 生成 diff → 原配置落盘备份 → 下发后回读验证 hostname**。
单台失败不影响其他设备，每台都有独立日志与结果记录。

## Web 界面（推荐日常使用）

命令行适合做脚本和排障，日常纳管用 Web 界面，一条命令起服务：

```powershell
python -X utf8 -m netonboard web --port 8000
# 浏览器打开 http://127.0.0.1:8000
```

三种启动方式，按场景选：

| 方式 | 命令 | 特点 |
|---|---|---|
| 双击脚本 | `start.bat` | 最省事，自动开浏览器；**关掉窗口即停服务** |
| 命令行 | `python -X utf8 -m netonboard web --port 8000 --open` | 自带开浏览器（`--open` 可省） |
| 后台常驻 | `start /b python -X utf8 -m netonboard web --port 8000 > web.log 2>&1` | 不占终端，日志落 `web.log` |

界面长这样（左：待纳管列表；右：配置预览，新增行高亮）：左侧 6 列 —— 勾选 / 地址 / 设备（厂商+型号+版本）/ 驱动 / 状态 / 操作；右侧三页签 —— 配置预览、任务日志、执行结果。

> 界面截图见本地 `docs/ui-preview.png`、`docs/ui-results.png`（二进制未随仓库推送，克隆后如需图可在自己机器上重新截图）。

### 顶栏信息

| 位置 | 含义 |
|---|---|
| 服务 | 绿色「在线」= 后端可达；红色「已断开」= 后端进程没了（每 5 秒自动探测，恢复后无需刷新页面） |
| 网段 | 自动读取本机在用网卡的网段（如 `192.168.2.0/24`），改网卡后刷新即变 |
| 网关 | 本机默认网关，同时作为 `ntp`/`syslog` 的默认指向 |
| 凭证 | 当前 `config.yaml` 里配的管理账号（默认 `admin`）；未改 `CHANGE_ME` 会显示「未设置」 |
| 模式 | 「真实模式」= 扫描到真机；「演示数据」= 没扫到可识别设备，自动降级 |

### 五步流程

1. **扫描当前网段** —— 点一下即开始（ARP + ICMP + 22/23/161/80/443 探测 + 指纹识别），进度在「任务日志」里滚动。也可点「载入演示数据」直接看流程。
2. **勾选设备** —— 列表按「地址 / 设备（厂商+型号+版本）/ 驱动 / 状态 / 操作」展示；「新」= 台账里没有，「已建档」= 见过。
3. **预览** —— 右侧「配置预览」出该设备将下发的完整命令，**新增行高亮**，同时显示「安全预检通过」或拦截原因。
4. **预检选中 / 下发选中** —— 预检只连上去看 diff，不改任何配置；「下发选中」会弹二次确认，确认后才真正下发，并逐台回读验证 hostname。
5. **执行结果** —— 「执行结果」页看每台的状态（已下发 / 已拦截 / 失败 / 已下发未验证）与回读验证结论，一键「导出 CSV 报告」。

### 无真机时的演示模式（重要）

本机网段里如果只有家用网关，会扫到但识别不出厂商，界面不会空着：

- 自动载入 3 台虚拟设备：`192.168.100.11` 华为 S5720-28X-SI-AC、`.12` H3C S5130S-28P-EI、`.13` 锐捷 RG-S2910-24GT4XS-E
- 底部提示条标明「演示数据」，并列出扫到但未识别的主机（IP + 开放端口）
- 演示设备的下发走**模拟执行**：不连网络、返回拟真的「已下发 / 通过（模拟）」，用于验收界面与报告产出
- 接上真机后点「扫描当前网段」，演示数据自动被真实结果替换

### 环境与账号设置

点顶栏「环境与账号设置」可在线改（写入 `config.yaml`，即时生效，无需重启）：

| 字段 | 说明 |
|---|---|
| 扫描网段 | 默认 `auto`（跟随本机网段）；也可填 `10.0.0.0/24` 或 `10.0.0.0/24,10.0.1.0/24` |
| 管理账号 / 密码 | 三家共用；密码写入本地配置文件，**别把 config.yaml 提交到公开仓库** |
| 管理 VLAN / 主机名前缀 | 生成基线用，如 `100` / `NEW` → 主机名 `NEW-SW-01` |
| 并发数 | 同时连几台（默认 8；现场链路差时降到 3~5） |

若自动探测取不到网段（无网卡、全虚拟网卡等），回退到 `192.168.100.0/24` 并给出提示，界面仍可完整走通。

### 接口一览（便于二次集成）

| 接口 | 作用 |
|---|---|
| `GET /api/env` | 本机网段/网关/凭证状态/是否演示模式 |
| `POST /api/scan` | 触发扫描（`{"force_demo": true}` 可直接载入演示数据），返回 `job_id` |
| `GET /api/jobs/{job_id}` | 任务状态 + 日志（轮询用） |
| `GET /api/devices` | 待纳管列表 + 未识别主机 |
| `POST /api/preview` | 单台预览，body `{"ip": "..."}`，返回命令、diff（`to_add`/`already`）、安全预检结果 |
| `POST /api/onboard` | 批量预检/下发，body `{"ips": [...], "apply": false}`；`apply=true` 才是真下发 |
| `GET /api/results` | 执行结果 |
| `GET /api/report.csv` | CSV 报告下载 |
| `POST /api/config` | 在线改配置（网段/账号/基线） |
| `GET /api/health` | 存活探测 |

> 接口文档：服务启动后访问 `http://127.0.0.1:8000/docs`（FastAPI 自带 Swagger）。

## 排障：页面报「Failed to fetch」/ 顶栏「服务 已断开」

这**不是代码 bug**，是后端进程已经不在了，浏览器连不上 127.0.0.1:8000。

| 现象 | 原因 | 处理 |
|---|---|---|
| 顶栏红色「已断开」，状态栏提示「后端服务连不上」 | uvicorn 进程被杀 / 终端被关 / 后台任务被系统回收 | 双击 `start.bat`（或命令行启动），页面 5 秒内自动变回「在线」，**不用刷新** |
| 启动时提示端口占用 | 已有一个实例在跑 | 直接访问 `http://127.0.0.1:8000`；或 `--port 8001` 换端口并访问新端口 |
| 页面能开但所有操作都失败 | 页面开在旧端口（如页面是 8000、服务跑在 8001） | 关掉旧标签页，访问当前端口 |
| 断线后点了按钮 | 前端已提示重启方法，恢复后重新点一次即可 | 上一次操作不会留下半截配置（下发是逐台原子执行的） |

判断后端是否活着，最快一条命令：

```powershell
curl http://127.0.0.1:8000/api/health
# {"ok":true,"ts":"2026-12-25 22:57:02"}
```

## 三家的关键差异（模板已处理）

| 维度 | 华为 | H3C | 锐捷 |
|---|---|---|---|
| netmiko 驱动 | `huawei` | `hp_comware` | `ruijie_os` |
| 管理接口 | `Vlanif100` | `Vlan-interface100` | `VLAN 100` |
| 取消防关命令 | `undo` | `undo` | `no` |
| 保存配置 | `save` + 交互确认 Y | `save force` | `write` |
| 接口简写 | `GigabitEthernet0/0/1` | `GigabitEthernet1/0/1` | `GigabitEthernet 0/1` |

**H3C 在 netmiko 里是 `hp_comware`，写成 huawei 会因命令差异直接失败**；华为部分 VRP8 设备需把驱动改成 `huawei_vrpv8`。
VLAN 编号、Loopback、SNMP 版本等参数按现场改 `config.yaml` 的 `baseline` 段即可，不用动代码。

## 识别可靠性说明

三级 fallback 的置信度从高到低：

1. **SNMP sysObjectID**（还原度最高，不用登录）：`.1.3.6.1.4.1.2011`=华为，`25506`=H3C，`4881`=锐捷
2. **SSH banner / sysDescr 文本特征**：`SSH-2.0-HuaweiSSH`、`H3C Comware`、`Ruijie RGOS`
3. **netmiko SSHDetect**：需账号，登录后按回显比对

型号解析取"最长命中"，因为 `display version` 里常同时出现 `S5720` 和 `S5720-28X-SI-AC`，后者才是完整型号。
`sysObjectID → 型号` 的映射表在 `data/oid_vendors.json`，这是识别准确率的核心资产，按现场设备持续补充。

## 已知限制

1. **仅支持 SNMPv1/v2c**，只开 SNMPv3 的设备要靠 banner 或登录探测识别。
2. **只能发现同网段/路由可达的设备**。若交换机在独立管理 VLAN，把本机接到该 VLAN，或在 `config.yaml` 里直接写管理网段。
3. **设备必须有管理 IP**（本工具是 L1 方案）。完全空白的出厂设备需要先做 DHCP/IP 引导，另议。
4. **默认账号密码需先确认**。三家出厂默认不同，`config.yaml` 里的 `credentials` 必须改成现场值，建议用环境变量 `NETONBOARD_USER` / `NETONBOARD_PASS` 注入。
5. baseline 模板是"最小安全基线"（管理 VLAN、改本地账号、开 SSH 关 Telnet、NTP、Syslog、SNMP location），未包含 ACL、STP 边缘端口、端口安全等，需按现场策略在模板里追加。
6. diff 是行级粗比对，不做上下文匹配；存在"等价但写法不同"的命令会重复下发（对幂等性无影响，但 diff 看着多）。

## 下一步可扩展

- 接真机联调：补 `data/oid_vendors.json` 里实际设备的 sysObjectID → 型号映射（这是识别准确率的关键）
- 批量并发上限与失败重试策略参数化（当前靠 `config.yaml` 的 `concurrency`）
- 纳管后自动触发 Oxidized 备份、NetBox 建档（`inventory.netbox_upsert` 已留接口）
- 合规巡检：定期回读配置，比对基线漂移
- L2 延伸：完全空白设备的最小引导配置（DHCP Option 43 / 自动配置脚本）桥接 ZTP
