# TIENCHU Open5GS-NTN 融合核心网控制台

从工程根目录运行，仅依赖 **Python 3.6+** 标准库，所有前端资源均随工程内置（零外部 CDN 请求）。默认监听 `0.0.0.0:5000`，仅允许本机回环、局域网私网或链路本地源地址（及对应 `Host` 头）访问，公网来源请求在静态页面与 `/api/*` 入口均直接返回 `403`；端口可通过 `--port` 指定，监听地址可通过 `--bind` 指定，支持 IPv4、IPv6 或 `::`。

## 本地演示

```sh
python3 web/server.py --demo
```

浏览器打开 `http://<本机局域网IP>:5000/`，账号 `admin`，密码 `admin`。首次登录必须改密。演示环境包含模拟的多制式（`NTN 5GC` / `TN 5GC` / `LTE EPC` / `IoT EPC`）基站、多 DNN/APN 隔离地址池、控制面/用户面性能指标及 86 台不同状态（`Connected` / `Idle` / `PSM`、`NR` / `VoNR` / `VoLTE` / `CP` / `UP` / `Non-IP`）终端，支持在内存中进行签约增删改、账号启停与在线 UE 寻呼/释放连接/强制下线交互演示，不会读写磁盘数据库。

## Linux 实机接入与不停机热管理

1. 按照工程根 [README.md](../README.md) 构建最新 Open5GS-NTN 网元：
   ```sh
   sudo scripts/ntn.sh deps
   scripts/ntn.sh build
   ```
   管理端与核心网各网元（`open5gs-hssd` / `open5gs-udrd` / `open5gs-pcfd` / `open5gs-pcrfd` / `open5gs-mmed` / `open5gs-amfd`）共享同一个本地加密 SQLite 库 `data/epc.db`（禁止软链接），运行参数保存在 `core_settings` 表。
2. **双栈本机实时管理端口**：`open5gs-mmed` 默认监听 `127.0.0.1:9091`（可通过网管 `metrics_bind_addr` / `metrics_port` 调整），`open5gs-amfd` 默认监听 `127.0.0.1:9092`，供网管不停机热同步签约（`/api/admin/subscribers/reload`）、下发 NAS 短信及管控在线 4G/5G UE。该端口仅绑定本机回环。
   可选在网元与网管进程环境中设置相同的 `EPC_ADMIN_TOKEN` 以启用本机 HTTP 管理接口令牌鉴权。
3. 建议使用专用服务账号与 `umask 077` 保护运行目录、快照文件与 `data/epc.db`（目录 `0700`、文件 `0600`）。数据库只在本机打开，不监听网络端口。`Ki`、`OP/OPc` 使用 `data/epc.db.key` 做 AES-256-CTR + HMAC 加密后写入 SQLite，鉴权序列号增量落盘于 `data/epc.db.sqn` 28 字节防撕裂 WAL，请勿将 `data/` 放入公开目录或对外共享。

在工程根目录通过 `scripts/ntn.sh`（底层调用 `scripts/start-spaceborne.sh` 与 `scripts/render_config.py`）启动核心网、Kamailio Lite IMS 与 Web 管理端。启动器默认启用 HTTPS，缺少证书时自动生成自签名 `data/web.crt` / `data/web.key`。首次启动默认账号 `admin`、密码 `admin`，登录后必须改密才能进入页面。会话有效期 8 小时。快照默认写到 `/tmp/srsepc/status.tsv`（4G MME）与 `/tmp/srsepc/status-amf.tsv`（5G AMF）：

```sh
sudo scripts/ntn.sh start          # 默认等价于 start all（4G + 5G + IoT + IMS + Web NMS）
sudo scripts/ntn.sh start 5G       # 地面信关站 5GC + IMS + Web NMS
sudo scripts/ntn.sh start ntn      # 星载再生载荷 5GC + IMS + Web NMS
sudo scripts/ntn.sh start 4G       # LTE EPC + Web NMS（加 all 同时启动 IMS）
sudo scripts/ntn.sh start iot      # NB-IoT / IoT-NTN EPC + Web NMS（加 all 同时启动 IMS）
scripts/ntn.sh status
sudo scripts/ntn.sh stop
```

## 功能模块说明

- **网络总览**：按 `NTN 5GC`、`TN 5GC`、`LTE EPC`、`IoT EPC` 四类制式展示签约与 DNN/APN 规模、在线 UE 状态环图（连接态 / 空闲态 / PSM）、在线 gNB / eNB 覆盖 TAC 数、多 DNN/APN 子网状态条、上下行吞吐量实时曲线、用户速率 TOP 5 以及最新告警。
- **签约用户（支持在线热签约、5G 切片 / PCC / IMS IFC 与策略管控）**：
  - 支持基础鉴权字段、MSISDN（5–15 位数字，自动规范化 BCD）、默认及额外 5G 切片（`SST|SD`）、按 DNN 会话 QoS、PCC 规则（含 GBR/MBR 与 ARP 优先级/抢占属性）及 IMS Cx IFC 触发规则，并支持**签约启停**、**允许 DNN/APN 白名单**、**允许 TAC 白名单**、**上下行 AMBR 限速 (kbps)** 及动态/静态地址分配。
  - 新增、编辑、启停、删除签约采用针对单 IMSI 的事务写入（保留并发运行态 `SQN` / `IMEISV` / MME 注册位置，重置 `SQN` 或删除用户时同步清理 `epc.db.sqn`），并实时通知在线 MME (`:9091`) 与 AMF (`:9092`) 热重载；停用或删除已在线用户时自动双栈触发强制下线。
- **短信**：聚合查询 4G MME 与 5G AMF 本地 NAS SMSC 最近记录，管理员可按 15 位 IMSI 下发短信。终端空闲时短信先入库，待恢复连接后再投递。
- **在线 UE 与实时管控**：展示在线 4G/5G 终端的制式、IMSI、IMEI/PEI、分配 IPv4 / IPv6、接入 DNN/APN、当前 TAC、服务/末次 gNB/eNB、接入模式与实时速率，支持一键执行**主动寻呼 (`page`)**、**释放连接 (`release_s1`)**、**强制下线 (`detach`)** 与**封禁并踢下线 (`disable_and_detach`)**。
- **接入基站（gNB / eNB 多 TAC 视图）**：展示所有活动 NG/S1 基站的类型、ID、名称、SCTP 关联 ID、支持 TAC 列表标签及关联/驻留终端数。
- **DNN / APN 地址池**：展示各业务地址池的子网 CIDR、IPv6 前缀、网关、终端间隔离 / 跨 DNN 隔离策略标签、4G+5G 合并活动会话数与容量进度条，以及越权隔离丢包统计（`apn_isolation_dropped`）。
- **网元性能**：合并展示 5G NG 接入、4G S1 接入、注册与跟踪区更新、三级智能寻呼、SMF/UPF 会话转发、安全隔离、IMS/NAS 短信及 UPF AMBR / SCEF T6a 累计指标与 60 秒滑动窗口增量。
- **核心网配置**：按 `NTN 5GC`、`TN 5GC`、`LTE EPC`、`IoT EPC` 分页查看并修改 `data/epc.db` 中的 PLMN、AMF/MME 标识、NGAP/S1AP 与 GTP-U 地址、DNN 地址池、安全算法、5G NR-NTN / 4G IoT-NTN 轨道参数、PSM/eDRX、SCEF T6a、CP-RoHC 及 Kamailio IMS 参数。点击「重启核心网与 IMS」向启动器发送 `SIGUSR1` 重新渲染 `nf.yaml` / `kamailio.cfg` / `rtpengine.conf` 并热重启网元（Web 网管保持在线）。
- **登录用户、告警中心与操作日志**：支持管理员/只读用户分级、按客户端 IP 登录防爆破、动态阈值配置、告警确认、最近 500 条脱敏操作审计以及跨分页导出 UTF-8 CSV。

## 运维与自检

- 运行中的 MME 与 AMF 每秒原子替换输出 TSV 快照；快照超过 6 秒未更新将自动触发「核心网采集数据中断」严重告警。
- 修改或部署前可执行内置回归测试套件验证：
  ```sh
  python3 -B -m unittest discover -s web -p "test_*.py" -v
  ```
