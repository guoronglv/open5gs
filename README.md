# Open5GS-NTN

Open5GS 2.8 core (4G EPC + 5GC) extended for LEO NTN (≤ 1000 km):
SQLite-only subscriber DB (no MongoDB/MySQL), CIoT/NB-IoT NTN features
(CP-RoHC, SCEF T6a NIDD with feeder-link store-and-forward, SMS over NAS,
PSM/eDRX, smart LEO paging), multi-APN UPF isolation + AMBR policing, and a
lightweight Kamailio IMS for intra-satellite VoLTE/VoNR calls and
cross-generation SMS when no ground station is visible.

The project is self-contained: build, run and test only use files in this tree.

## Quick start (Debian/Ubuntu, x86_64 or arm64)

```bash
sudo scripts/ntn.sh deps                 # build + runtime packages
scripts/ntn.sh build                     # -> build/
scripts/ntn.sh test                      # C unit/protocol suites + Web NMS tests
sudo scripts/ntn.sh verify full          # live end-to-end check (or: verify 4g)
sudo scripts/ntn.sh start 5G             # ground 5GC + gateway + IMS
sudo scripts/ntn.sh start 4G             # LTE EPC
sudo scripts/ntn.sh start 4G all         # LTE EPC + IMS
sudo scripts/ntn.sh start iot            # NB-IoT EPC
sudo scripts/ntn.sh start iot all        # NB-IoT EPC + IMS
sudo scripts/ntn.sh start ntn            # spaceborne 5GC + IMS
sudo scripts/ntn.sh start                # same as start all
sudo scripts/ntn.sh start all            # 4G + 5G + IoT + IMS
scripts/ntn.sh status
sudo scripts/ntn.sh stop
```

| Command | What it does |
|---|---|
| `deps` | apt packages (official sources only) incl. kamailio + sqlite modules |
| `build [--arch aarch64] [--clean] [-j N]` | meson/ninja, `-Dmongodb=disabled -Dsqlite=enabled`; aarch64 uses `cross/aarch64-linux-gnu.ini` and honours `SYSROOT` |
| `test` | `meson test` + `web/` unit tests |
| `verify [full\|4g]` | boots every NF + Kamailio + Web NMS on loopback and checks DB migration, admin API, SMS bridge, local SIP call, RSS |
| `start [5G\|4G\|iot\|ntn\|all]` | starts one core profile via `scripts/start-spaceborne.sh` with a pidfile; bare `start` defaults to `all`; `start 4G all` / `start iot all` also start IMS |
| `dist [--arch ...]` | `dist/open5gs-ntn-<arch>.tar.gz` (binaries, libs, configs, launcher, web) |
| `clean` | remove build and runtime dirs |

Paths default to `<root>/{build,data,logs,run}`; override with `BUILD_DIR`,
`DATA_DIR`, `LOG_DIR`, `RUN_DIR`.

## Profiles

| Profile | What it starts |
|---|---|
| `start 5G` | Ground gateway 5GC: nrf scp udr udm ausf pcf nssf bsf hss pcrf smf upf amf + Kamailio IMS + Web NMS |
| `start 4G` | LTE EPC (`ground-gateway-leo-4g.yaml`): mme hss sgwc sgwu smf upf pcrf + Web NMS；默认 internet APN，关闭 PSM/eDRX/SCEF |
| `start 4G all` | LTE EPC + Kamailio IMS + Web NMS |
| `start iot` | NB-IoT EPC (`ground-gateway-leo-iot.yaml`): mme hss sgwc sgwu smf upf pcrf + Web NMS；默认 iot APN，开启 PSM/eDRX/SCEF/CP-RoHC |
| `start iot all` | NB-IoT EPC + Kamailio IMS + Web NMS |
| `start ntn` | Spaceborne 5GC: nrf scp udr udm ausf pcf nssf bsf hss pcrf smf upf amf + Kamailio IMS + Web NMS |
| `start` / `start all` | Ground gateway full stack: 16 NFs (4G+5G) + Kamailio IMS + Web NMS |

Set `NTN_WEB=0` to skip the Web NMS (≈ 21 MB). Configs: `configs/ntn/`.

## S11-U and radio access selection

The mixed EPC templates use S1 Setup and eNB Configuration Update to
associate each Supported TAs RAT-Type with the advertising S1 connection,
PLMN and TAC. Initial UE Message selects the matching entry. An absent RAT
extension normally denotes LTE. A legacy NB-only eNB can be identified by
its 28-bit E-UTRAN Cell Identifier (decimal). In a mixed network, leave
`nbiot_tacs` empty. The IoT-only template deliberately uses `"*"`.

Example values under the existing MME section for a single-host deployment

```yaml
mme:
  ntn:
    s11u_addr: 127.0.0.2
    nbiot_tacs: ""
    nbiot_cells: "66049,66050"
    lte_cells: "66051"
```

Omit the cell lists when the S1 association and TAI uniquely identify
the access. Each list accepts up to 64 decimal identifiers. Overrides are
MME-wide and require unique cell identifiers across the served PLMNs.
Conflicting S1 entries require a cell mapping. If a shared eNB omits
RAT-Type entirely, provision its NB cells explicitly. CIoT, PSM and eDRX
capabilities alone cannot identify a radio access. TS 23.401 requires
separate tracking areas for NB-IoT and WB-E-UTRAN. Sharing a TAI is a
compatibility mode with no guarantee of inter-RAT TAU.

Use a routable local IP for `s11u_addr` when the SGW-U is remote. The MME
binds and advertises this address on UDP 2152 and fails startup if binding
fails. Omitting the address disables the MME S11-U socket. The integrated
SGW uses a common access-side endpoint pool for S1-U and S11-U.
Run `meson test -C build --suite ntn --print-errorlogs` on the target build.

## Web NMS

`web/server.py` (Python 3.6+, stdlib only). By default it listens on **all
interfaces, `0.0.0.0:5000`, over HTTPS**, so any machine on the same network can
open `https://<host-ip>:5000/` (the launcher prints the URL). A self-signed
certificate is generated into `data/web.crt` / `data/web.key` on first start, so
the browser shows a one-time warning; replace those two files to use your own.
Requests from non-private (public) addresses are rejected by the server.
The first login must change the default password.

Settings: `WEB_BIND` (e.g. `127.0.0.1` for local only), `WEB_PORT`, `WEB_TLS=0` for
plain HTTP, `NTN_WEB=0` to disable. Open TCP/5000 in the host firewall if one is enabled.

* **Subscribers** (`签约用户`): edits `data/epc.db` directly (IMSI, encrypted Ki/OPc,
  IMS `MSISDN`, 5G slice `SST`/`SD`, extra slices, per-DNN QoS/PCC, IMS IFC,
  allowed APNs/TACs, AMBR); running daemons pick up
  changes automatically (~1 s background SQLite sync). Live UE control is split by RAT:
  4G/IoT paging and detach go to the MME admin API on `127.0.0.1:9091`, 5G paging and
  deregistration go to the AMF admin API on `127.0.0.1:9092`. Either NF being up is
  enough for the console to show live status.
* **Core & IMS configuration** (`核心网配置`): unified settings for shared PLMN & 4G
  MME/IoT-NTN, **5G AMF & NR-NTN** (GUAMI, NGAP TACs, S-NSSAI, NIA/NEA, orbit/altitude/RTT
  margin, 5G NAS-SMS SIP bridge), and **Kamailio Lite IMS + RTPEngine** (IMS domain,
  P-CSCF IP/port, intra-satellite local calls, cross-generation SMS bridge, Diameter Rx,
  SIP timers). Clicking **重启核心网与 IMS** runs `scripts/render_config.py` and signals
  `SIGUSR1` to the launcher to hot-restart the core NFs and Kamailio while keeping the
  Web NMS online.

## Database compatibility

`data/epc.db` is the encrypted SQLite store (`epc.db.key` master key,
`epc.db.sqn` SQN journal). Databases from the earlier 14-column standalone EPC
migrate in place. Current subscriber rows also keep IMEISV, serving MME
host/realm and purge flag, and 5G session lookup matches both SST and SD.
Optional child tables store extra slices, per-DNN QoS/PCC rules and IMS IFC;
empty child tables keep the original single-slice / APN-whitelist behaviour.
`tests/data/make_legacy_epc_db.py` builds a legacy fixture for the migration test.

## Not covered by the automated checks

* RTP media relay: install `rtpengine`; the launcher starts it when present.
* Real eNB/gNB/UE attach, paging, SMS delivery to a NAS terminal, Non-IP data.
* IMS REGISTER with Cx AKA against the HSS, and Rx dedicated bearers
  (`#!define WITH_RX` in `configs/ntn/ims/kamailio-ntn-ims.cfg`).
* aarch64 cross build needs ARM64 target libraries (`SYSROOT`).
