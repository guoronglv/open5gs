#!/usr/bin/env bash
# ==============================================================================
# Open5GS-NTN launcher
# ==============================================================================
# 1. renders the runtime configuration from the shipped templates plus the
#    settings saved in the Web NMS (scripts/render_config.py),
# 2. brings up the multi-APN TUN devices,
# 3. starts the selected core NFs, and IMS when the profile needs it,
# 4. supervises the NFs (auto-restart) and, on SIGHUP, re-renders the
#    configuration and restarts the core (+ IMS). The Web NMS itself keeps running.
#
# Environment:
#   BUILD_DIR  build tree        (default <root>/build)
#   DATA_DIR   epc.db, IMS db    (default <root>/data)
#   LOG_DIR    daemon logs       (default <root>/logs)
#   RUN_DIR    rendered configs  (default <root>/run)
#   PROFILE    5g | 4g | iot | ntn | all
#   START_IMS  1 start Kamailio/RTPEngine; 0 skip IMS (4g/iot default)
#   CFG_FILE   NF YAML template  (optional override)
#   NTN_WEB    1 (default) | 0   start the Web NMS
#   WEB_BIND / WEB_PORT          Web NMS listen address (default 0.0.0.0:5000, LAN-wide)
#   WEB_TLS    1 (default) | 0   HTTPS with an auto-generated self-signed certificate
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -d "${ROOT_DIR}/lib" ]]; then
    export LD_LIBRARY_PATH="${ROOT_DIR}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
fi
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
DATA_DIR="${DATA_DIR:-${ROOT_DIR}/data}"
LOG_DIR="${LOG_DIR:-${ROOT_DIR}/logs}"
RUN_DIR="${RUN_DIR:-${ROOT_DIR}/run}"
PROFILE="$(printf '%s' "${PROFILE:-ntn}" | tr '[:upper:]' '[:lower:]')"
IMS_DIR="${ROOT_DIR}/configs/ntn/ims"
OUT_DIR="${RUN_DIR}/rendered"
NTN_WEB="${NTN_WEB:-1}"
WEB_BIND="${WEB_BIND:-0.0.0.0}"
WEB_PORT="${WEB_PORT:-5000}"
WEB_TLS="${WEB_TLS:-1}"
IMS_REQUESTED="${START_IMS:-}"
START_IMS=0

# 5G SA + IMS needs HSS/PCRF for Kamailio Cx/Rx. LTE and NB-IoT share the EPC NFs.
NF_5GC=(nrf scp udr udm ausf pcf nssf bsf hss pcrf upf smf amf)
NF_EPC=(hss pcrf upf sgwu smf sgwc mme)
NF_ALL=(nrf scp udr udm ausf pcf nssf bsf hss pcrf upf sgwu smf sgwc mme amf)

case "${PROFILE}" in
    5g)
        CFG_FILE="${CFG_FILE:-${ROOT_DIR}/configs/ntn/ground-gateway-leo.yaml}"
        DAEMONS=("${NF_5GC[@]}")
        START_IMS=1
        ;;
    4g)
        CFG_FILE="${CFG_FILE:-${ROOT_DIR}/configs/ntn/ground-gateway-leo-4g.yaml}"
        DAEMONS=("${NF_EPC[@]}")
        if [[ "${IMS_REQUESTED}" == "1" ]]; then START_IMS=1; fi
        ;;
    iot)
        CFG_FILE="${CFG_FILE:-${ROOT_DIR}/configs/ntn/ground-gateway-leo-iot.yaml}"
        DAEMONS=("${NF_EPC[@]}")
        if [[ "${IMS_REQUESTED}" == "1" ]]; then START_IMS=1; fi
        ;;
    ntn)
        CFG_FILE="${CFG_FILE:-${ROOT_DIR}/configs/ntn/spaceborne-leo.yaml}"
        DAEMONS=("${NF_5GC[@]}")
        START_IMS=1
        ;;
    all)
        CFG_FILE="${CFG_FILE:-${ROOT_DIR}/configs/ntn/ground-gateway-leo.yaml}"
        DAEMONS=("${NF_ALL[@]}")
        START_IMS=1
        ;;
    *)
        echo "[NTN] ERROR: unknown PROFILE=${PROFILE} (use 5g, 4g, iot, ntn, all)" >&2
        exit 1
        ;;
esac

mkdir -p "${DATA_DIR}" "${DATA_DIR}/coarse_loc" "${LOG_DIR}" "${RUN_DIR}" /tmp/srsepc
chmod 700 "${DATA_DIR}"

# ---- configuration rendering ---------------------------------------------------
render_config() {
    python3 "${ROOT_DIR}/scripts/render_config.py" \
        --db "${DATA_DIR}/epc.db" --template "${CFG_FILE}" --ims-dir "${IMS_DIR}" \
        --out-dir "${OUT_DIR}" --data-dir "${DATA_DIR}" --log-dir "${LOG_DIR}" \
        --fdx-dir "${ROOT_DIR}/lib" --fdx-dir "${BUILD_DIR}/subprojects/freeDiameter/extensions"
    # shellcheck disable=SC1090
    source "${OUT_DIR}/ntn.env"
}

# ---- IMS registrar database (SQLite, no MySQL) ----------------------------------
if [[ "${START_IMS}" == "1" ]]; then
    IMS_DB="${DATA_DIR}/ims_usrloc.db"
    if [[ ! -s "${IMS_DB}" ]] && command -v sqlite3 >/dev/null 2>&1; then
        for sql in standard-create.sql usrloc-create.sql; do
            if [[ -f "/usr/share/kamailio/db_sqlite/${sql}" ]]; then
                sqlite3 "${IMS_DB}" < "/usr/share/kamailio/db_sqlite/${sql}"
            fi
        done
    fi
fi

# Kamailio CDP resolves Diameter peers by FQDN; map the loopback NFs idempotently.
ensure_host() {
    grep -qE "[[:space:]]$2(\$|[[:space:]])" /etc/hosts 2>/dev/null || echo "$1 $2" >> /etc/hosts
}
ensure_host 127.0.0.8 hss.localdomain
ensure_host 127.0.0.9 pcrf.localdomain

# ---- multi-APN TUN devices ------------------------------------------------------
setup_tun() {
    local dev="$1" cidr4="$2" cidr6="$3"
    if ! ip link show "${dev}" >/dev/null 2>&1; then
        ip tuntap add name "${dev}" mode tun
    fi
    ip addr flush dev "${dev}" || true
    ip addr add "${cidr4}" dev "${dev}"
    ip -6 addr add "${cidr6}" dev "${dev}" || true
    ip link set "${dev}" mtu 1358 up
}

echo "[NTN] Configuring isolated multi-APN TUN interfaces..."
setup_tun ogstun     "10.45.0.1/16" "2001:db8:cafe::1/48"
setup_tun ogstun_ims "10.46.0.1/16" "2001:db8:caff::1/48"
setup_tun ogstun_iot "10.47.0.1/16" "2001:db8:cb00::1/48"

declare -A PIDS

spawn_nf() {
    local nf="$1"
    local bin="${BUILD_DIR}/src/${nf}/open5gs-${nf}d"
    [[ -x "${bin}" ]] || bin="$(command -v "open5gs-${nf}d" || true)"
    if [[ -n "${bin}" && -x "${bin}" ]]; then
        "${bin}" -c "${OUT_DIR}/nf.yaml" >>"${LOG_DIR}/${nf}.log" 2>&1 &
        PIDS["${nf}"]=$!
        echo "[NTN] Started open5gs-${nf}d (PID=${PIDS[${nf}]})"
    else
        echo "[NTN] WARNING: open5gs-${nf}d not found" >&2
    fi
}

start_core() {
    render_config
    # the P-CSCF address may differ from the .1 gateway of the IMS APN
    if [[ "${START_IMS}" == "1" ]]; then
        ip addr add "${PCSCF_IP}/32" dev ogstun_ims 2>/dev/null || true
    fi
    local nf
    for nf in "${DAEMONS[@]}"; do
        spawn_nf "${nf}"
        sleep 0.2
    done
    if [[ "${START_IMS}" == "1" ]]; then
        if command -v rtpengine >/dev/null 2>&1; then
            rtpengine --config-file="${OUT_DIR}/rtpengine.conf" >>"${LOG_DIR}/rtpengine.log" 2>&1 &
            PIDS["rtpengine"]=$!
            echo "[NTN] Started RTPEngine (PID=${PIDS[rtpengine]})"
        else
            echo "[NTN] NOTE: rtpengine not installed; SIP signalling works but RTP is not relayed"
        fi
        if command -v kamailio >/dev/null 2>&1; then
            kamailio -DD -E -m 16 -M 4 -f "${OUT_DIR}/kamailio.cfg" >>"${LOG_DIR}/kamailio.log" 2>&1 &
            PIDS["kamailio"]=$!
            echo "[NTN] Started Kamailio Lite IMS (PID=${PIDS[kamailio]}, ${IMS_DOMAIN} ${PCSCF_IP}:${SIP_PORT})"
        fi
    fi
}

stop_core() {
    local k pid
    for k in "${!PIDS[@]}"; do
        [[ "${k}" == "web" ]] && continue
        pid="${PIDS[${k}]}"
        kill "${pid}" 2>/dev/null || true
    done
    for k in "${!PIDS[@]}"; do
        [[ "${k}" == "web" ]] && continue
        wait "${PIDS[${k}]}" 2>/dev/null || true
        unset "PIDS[${k}]"
    done
}

start_web() {
    [[ "${NTN_WEB}" == "1" && -f "${ROOT_DIR}/web/server.py" ]] || return 0
    local web_args=(--db "${DATA_DIR}/epc.db" --bind "${WEB_BIND}" --port "${WEB_PORT}")
    local scheme=http
    if [[ "${WEB_TLS}" == "1" ]]; then
        # Self-signed certificate is generated on first start (browser warns once).
        web_args+=(--tls --cert "${DATA_DIR}/web.crt" --key "${DATA_DIR}/web.key")
        scheme=https
    fi
    NTN_LAUNCHER_PID=$$ NTN_TEMPLATE="${CFG_FILE}" NTN_ROOT="${ROOT_DIR}" \
    EPC_WEB_SNAPSHOT=/tmp/srsepc/status.tsv AMF_WEB_SNAPSHOT=/tmp/srsepc/status-amf.tsv \
    AMF_ADMIN_URL="${AMF_ADMIN_URL:-http://127.0.0.1:9092}" \
        python3 "${ROOT_DIR}/web/server.py" "${web_args[@]}" >>"${LOG_DIR}/web.log" 2>&1 &
    PIDS["web"]=$!
    local lan_ip
    lan_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    echo "[NTN] Web NMS: ${scheme}://${lan_ip:-<host-ip>}:${WEB_PORT}/  (bind ${WEB_BIND}; first login must change the default password)"
}

reload_core() {
    RELOADING=1
    echo "[NTN] Reload signal received: re-rendering configuration and restarting core..."
    # never take the core down for a configuration that cannot be rendered
    if ! render_config; then
        echo "[NTN] ERROR: configuration render failed; keeping the running core unchanged" >&2
        RELOADING=0
        return 0
    fi
    stop_core
    start_core
    RELOADING=0
    echo "[NTN] Core restarted with the saved Web NMS configuration."
}

shutdown_all() {
    echo "[NTN] Stopping..."
    if [[ -n "${SLEEP_PID:-}" ]]; then
        kill "${SLEEP_PID}" 2>/dev/null || true
    fi
    if [[ ${#PIDS[@]} -gt 0 ]]; then
        kill -TERM "${PIDS[@]}" 2>/dev/null || true
        local i alive p
        for i in $(seq 1 40); do
            alive=0
            for p in "${PIDS[@]}"; do
                if [[ -n "${p}" ]] && kill -0 "${p}" 2>/dev/null; then
                    alive=1
                    break
                fi
            done
            if [[ ${alive} -eq 0 ]]; then
                break
            fi
            sleep 0.1
        done
    fi
    exit 0
}

RELOADING=0
trap reload_core USR1 HUP
trap shutdown_all INT TERM

start_core
start_web

echo "[NTN] Services active (PROFILE=${PROFILE}, template=$(basename "${CFG_FILE}"), ims=${START_IMS})."
while true; do
    sleep 3 &
    SLEEP_PID=$!
    wait "${SLEEP_PID}" 2>/dev/null || kill "${SLEEP_PID}" 2>/dev/null || true
    [[ "${RELOADING}" == "1" ]] && continue
    for nf in "${DAEMONS[@]}"; do
        pid="${PIDS[${nf}]:-}"
        if [[ -n "${pid}" ]] && ! kill -0 "${pid}" 2>/dev/null; then
            echo "[NTN] Watchdog restarting open5gs-${nf}d..."
            spawn_nf "${nf}"
        fi
    done
done
