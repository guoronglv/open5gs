# 5GC、EPC 与 NTN 商用前检查

检查对象为 main 的 f25a64e 加本次检查时的本地改动及未跟踪源码。结论为暂缓商用。以下为静态代码路径核对和 Web 单测结果，未进行无线接入实测。P0 表示阻断相关业务上线，P1 表示商用验收前应关闭的风险。

## 四项修复进展

下文的 P0 记录保留首次检查时的代码位置。修复后的行为和部署前提如下。

| 项目 | 修复与验证边界 |
|---|---|
| LTE 和 NB-IoT | SMF 使用 E-UTRAN 家族处理承载，GTP 保留细分 RAT，S6a、Gx、S6b 映射到 Diameter。待验证现网对端是否接受卫星枚举 |
| CP-CIoT 双向数据 | Create Session 和 Modify Bearer 交换 MME 与 SGW 的 S11-U F-TEID，MME 通过 UDP 2152 双向收发。下行按 TEID、对端地址和签约地址核验后发送受保护的 ESM Data Transport。当前上行容器上限 2048 字节，下行 IP 包上限 1600 字节 |
| UPF 限速 | 在内部保持 64 位 bit/s，零值不限速，按毫秒补充令牌，保留不足一字节的余量。按方向选取非 GBR QER 的最大 MBR，仍需用真实多 QER 策略验收 |
| NR-NTN | NGAP 位置扩展和 TAC 映射按 UE 判定，SM 上下文创建与更新携带 RAT，SMF 创建策略时沿用会话 RAT。需实测移动后的策略重评估 |

### 部署前核对

- `mme.ntn.satellite_tacs` 和 `amf.ntn.satellite_tacs` 使用带引号的十进制逗号分隔字符串，最多 64 个 TAC，`"*"` 表示全部。开启 NTN 后，有 S1AP 或 NGAP 的 NTN TAI 信息或命中该列表时才使用配置轨道。旧配置缺少列表时仅依赖信令。每个网元实例使用一个轨道类型。
- 地面网关示例将 301、302、303 设为卫星 TAC，星载示例全部走卫星。混合部署使用 S1AP 的 Supported TAs RAT-Type 和当前基站、PLMN、TAC 识别接入类型。混合模板的 `nbiot_tacs` 已清空，IoT 专用模板仍按全部 NB-IoT 处理。仅支持 TAC 的旧配置需要核对并移除共享 TAC 上的强制映射。
- 在 Linux 执行 `meson test -C build --suite ntn --print-errorlogs`。本次 Windows 下用临时 Zig C 编译器运行 `tests/ntn/access_test.c`，覆盖 RAT、TAC、G-PDU 与限速。另用临时适配层、模拟承载上下文及本地 UDP 接收端隔离验证上行发送函数和项目 ROHC 实现，4 个原始包及 4 个 ROHC 包均逐字节还原。未启动真实网元。Web 单测 17 项通过，3 项跳过。

### S11-U 与同 TAC 的验收边界

本次按 [TS 29.274](https://www.etsi.org/deliver/etsi_ts/129200_129299/129274/17.12.00_60/ts_129274v171200p.pdf) 实现初始接入和恢复。MME 接口类型为 38，SGW 为 39。Create Session 请求与响应的承载内 F-TEID 实例分别为 7、6，Modify Bearer 为 4、3。SGW-U 沿用本工程共享的接入侧地址空间，SGW-C 在 S11 上显式协商 S11-U 并设置 PFCP 转发目标。分离的 SGW-U 地址池、跨 SGW 移动和完整 S1-U 往返切换仍待实网验证。

各模板默认绑定 `mme.ntn.s11u_addr` 为 `127.0.0.2`，仅适用于本机组网。分布式部署应改为 SGW-U 可路由的本机单播地址，并双向放行 UDP 2152。每个 MME 实例绑定一个 IPv4 或 IPv6 地址。接入释放期间的短时缓存只保留每承载一个下行包，全局最多 256 个、最长 30 秒。修改承载期间每承载最多暂存一个上行容器。该机制不能替代 SGW 休眠期缓存。

[TS 23.401 第 32 页](https://www.etsi.org/deliver/etsi_ts/123400_123499/123401/18.06.00_60/ts_123401v180600p.pdf#page=32) 要求 WB-E-UTRAN 与 NB-IoT 小区属于不同跟踪区。不同 PLMN 可复用 TAC 数字。同一 PLMN 同 TAC 的兼容模式依赖基站信令或小区映射，无法保证终端在两类无线接入间移动时触发 TAU。配置示例见 [README-NTN](README-NTN.md#s11-u-and-radio-access-selection)。

本机使用临时 Zig C 工具链运行了独立接入测试和 S11-U 协议测试。后者使用项目 GTPv2 与 TLV 编解码源码、临时内存和运行时适配器，核对四种报文的实际编码、标志长度、接口类型与零 TEID 拒绝。另用临时 Windows 套接字适配器、模拟 UE 和控制面回调验证 MME 收发模块的 IPv4 UDP 隧道中的 IPv4 和 IPv6 双向载荷、延迟上行、错误 TEID、对端地址错误、报文长度错误、目的地址不匹配、寻呼缓存、过期与清理。未运行完整 Linux 网元、真实鉴权加密、PFCP 联调、IPv6 外层隧道、跨厂商互通和容量长稳测试。

上线前分别用两台同 TAC 不同 RAT 的 eNB 和单台混合 eNB 验证 S1 Setup、eNB Configuration Update、附着、TAU、空闲态双向数据、释放和重新附着。抓取 S1AP、S11-C、S11-U、Sxa 和 S5/S8，确认每个 EBI 的 TEID 与承载一致，S5 不携带 MME 用户面端点，普通 LTE 走 S1-U。对重复 EBI、丢失响应、旧 TEID、PSM 和网元重启做负向测试。

## P0 首次检查记录（修复前）

1. **EPC 默认配置的会话建立存在确定的类型冲突。** scripts/start-spaceborne.sh:53–58 选择的 4g 和 iot 模板在第 83–85 行均开启 MME LEO。src/mme/mme-ntn-ciot.c:585–607 按全局轨道和 UE 的 CP 偏好、Non-IP 或 eDRX 授权推断接入类型。普通 LTE 也可能得到 11，NB-IoT 路径得到 15。关闭 NTN 后仍可能得到 8。src/mme/mme-s11-build.c:106 填入请求，src/sgwc/sxa-handler.c:445 重新编码原消息。src/smf/s5c-handler.c:207–242 只接受 EUTRAN 和 WLAN，其他类型返回缺少必选 IE。此处判定针对到达该分支的请求。修复时按实际接入区分地面与卫星，保留原 RAT，统一处理承载、移动性和 Diameter 映射。只放开入口还会遇到同文件 440–467 和 src/smf/gx-path.c:446–489 的断言分支。
2. **CP-CIoT 上行 IP 数据没有送达路径。** src/mme/mme-ntn-ciot.c:1677–1706 先累计字节，IP 分支仅尝试解压并打印日志，局部缓冲未送往用户面，失败也返回已处理。Non-IP 分支调用 T6a 后未检查发送结果。应分开处理原始 IP、压缩 IP 和 NIDD，记录送达、排队与失败，待处理完成后再执行相应释放流程。
3. **UPF 限速单位错误。** lib/pfcp/types.c:329–333 将线上的 kbit/s 乘 1000 转成 bit/s。src/upf/upf-ntn-policy.c:112–160 把内部值直接赋给 kbit/s 变量，达到 1000000 就清零，零值放行。单 QER 512 kbit/s 会被当作 512000 kbit/s，10 Mbit/s 会关闭该方向的桶。应统一使用 64 位速率和明确单位，区分无限制与实际高带宽签约，核对多 QER 下的会话聚合规则。此结论限于该 UPF 令牌桶。
4. **5G NTN 接入类型丢失。** src/amf/context.c:1539、2864 将 gNB 初始化为 NR 并返回该值，src/amf/nsmf-build.c:153 将结果发送给 SMF。未找到按实际接入更新卫星 RAT 的路径。src/amf/gmm-handler.c:2145 的定时器补偿不能区分同网地面和卫星用户。依赖 NR_LEO 进行接入限制或差异化策略的业务应暂停上线。应将接入信息绑定至 UE 当前连接并验证切换后更新。

## P1 隔离与可靠性

- **混合 PDN。** src/mme/esm-handler.c:115–137 把 Non-IP 状态放在 UE 上，并将会话请求类型改为 IPv4。src/mme/esm-build.c:235 和上行转发又读取 UE 标志。后建的 IP PDN 可影响先建的 NIDD 业务。应按会话或 EBI 保存与查找，验证两种建链顺序、单独释放和重建。
- **切片匹配。** lib/dbi/session.c:154–157 回退到 SQLite 后，lib/dbi/ogs-sqlite.c:1473–1495 检查 SST 和 DNN，未比较 SD。需验证同 SST、同 DNN、不同 SD 及未指定 SD 的授权结果。此项仅确认数据库层缺失检查，尚未证明端到端越权。
- **PSM 下行。** src/mme/mme-ntn-ciot.c:1561 设置缓存标志，1329 清除该标志。标志本身不能证明实际数据已缓存和重投。需联合 SGW、SCEF 和终端验证休眠期到包、唤醒重投、超时及重复投递。

## 验证范围与上线条件

Windows 本机执行 web 目录下的 python -B -m unittest discover -s . -p 'test_*.py'，20 项中 17 通过，3 跳过。缺少可用的 WSL Linux 环境及 Meson、Ninja，未构建 C 网元或执行 Linux 联调。scripts/ntn.sh:24 禁用 MongoDB，tests/meson.build:26–41 将注册、附着、切片、切换及语音等集成套件放在 libmongoc 条件下。tests/ntn/ciot_ntn_test.c:257–261 的模块测试和 scripts/verify_live_ntn.py 的本地服务检查不能替代这些流程。

| 验收项 | 通过依据 |
|---|---|
| SQLite 生产配置 | 在目标 Linux 架构构建，列出实际执行的套件。将关键集成用例接入 SQLite，保留失败日志和抓包 |
| 地面 LTE、NB-IoT、LEO 宽带与窄带 | 分别核对 S11、S5、Gx 类型及响应，验证附着、默认承载、双向流量、TAU、寻呼和释放，再做混合接入 |
| 5G SA 和 NR-NTN | 验证注册、鉴权、PDU 会话、N3/N6 双向流量、切片拒绝、地面与卫星切换、时延和覆盖中断恢复 |
| CIoT | 原始和压缩 IP、Non-IP 分别核对业务端载荷、计数、断链持久化、重启重投、PSM 和 eDRX |
| QoS | 单向和双向验证 512 kbit/s、1 和 10 Mbit/s、无限制、多 QER 及动态更新，排除初始突发后测稳态 |
| 商用运维 | 按合同容量和可用性指标完成并发、长稳、过载恢复、数据库及网元故障切换、备份恢复、计费对账和安全审计 |
| 语音与短信（如销售） | 真机 IMS 注册、Cx AKA、Rx 专用承载、双向媒体、跨代短信及回执。若要求 LTE 与 5G 连续性，另测跨系统移动性 |

标准核对采用 [3GPP TS 29.274 Rel-17 RAT Type 定义](https://www.etsi.org/deliver/etsi_ts/129200_129299/129274/17.12.00_60/ts_129274v171200p.pdf#page=303) 和 [TS 29.571 Rel-17 表 5.4.3.2-1](https://www.etsi.org/deliver/etsi_ts/129500_129599/129571/17.10.00_60/ts_129571v171000p.pdf#page=44)。本次未作全量标准符合性认证。
