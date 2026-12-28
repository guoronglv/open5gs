#!/usr/bin/env bash
# ==============================================================================
# Open5GS-NTN one-stop wrapper: dependencies, build, test, verify, run, package.
#
#   scripts/ntn.sh deps                       install build + runtime packages (Debian/Ubuntu, root)
#   scripts/ntn.sh build [--arch native|aarch64] [--clean] [-j N]
#   scripts/ntn.sh test                       C unit/protocol suites + Web NMS tests
#   scripts/ntn.sh verify [full|4g]           live end-to-end check (needs root: TUN, ports)
#   scripts/ntn.sh start [5G|4G|iot|ntn|all] start one core profile (needs root)
#   scripts/ntn.sh start                     same as start all
#   scripts/ntn.sh start  4G all | iot all    LTE or NB-IoT plus IMS
#   scripts/ntn.sh stop | status | logs [nf]
#   scripts/ntn.sh dist   [--arch ...]        tarball with binaries + configs + scripts + web
#   scripts/ntn.sh clean
#
# Environment overrides: BUILD_DIR, RUN_DIR, DATA_DIR, LOG_DIR, SYSROOT (aarch64).
# The project is fully self-contained: nothing outside this directory is read.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -d "${ROOT_DIR}/lib" ]]; then
    export LD_LIBRARY_PATH="${ROOT_DIR}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
fi
RUN_DIR="${RUN_DIR:-${ROOT_DIR}/run}"
PIDFILE="${RUN_DIR}/ntn.pid"
MESON_OPTS=(-Dmongodb=disabled -Dsqlite=enabled)

log()  { echo "[ntn] $*"; }
die()  { echo "[ntn] ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' not found. Run: scripts/ntn.sh deps"; }

usage() { sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

cmd_deps() {
    [[ $EUID -eq 0 ]] || die "deps must run as root"
    need apt-get
    # Only official sources: a stale third-party repo must not break the install.
    local apt_opts=()
    if [[ -f /etc/apt/sources.list ]]; then
        apt_opts=(-o Dir::Etc::sourcelist=/etc/apt/sources.list -o Dir::Etc::sourceparts=-)
    fi
    apt-get "${apt_opts[@]}" update || log "apt-get update reported errors; continuing"
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        build-essential meson ninja-build pkg-config flex bison git python3 \
        libsctp-dev libgnutls28-dev libgcrypt-dev libssl-dev libidn11-dev \
        libyaml-dev libmicrohttpd-dev libcurl4-gnutls-dev libnghttp2-dev \
        libtins-dev libtalloc-dev libsqlite3-dev \
        sqlite3 kamailio kamailio-sqlite-modules kamailio-ims-modules
    # Not started at boot: the launcher owns the Kamailio instance.
    systemctl disable --now kamailio >/dev/null 2>&1 || true
    log "optional for voice media: apt-get install rtpengine"
}

build_dir_for() {
    if [[ -n "${BUILD_DIR:-}" ]]; then echo "${BUILD_DIR}"; return; fi
    case "$1" in aarch64) echo "${ROOT_DIR}/build-aarch64" ;; *) echo "${ROOT_DIR}/build" ;; esac
}

cmd_build() {
    local arch=native clean=0 jobs
    jobs="$(nproc 2>/dev/null || echo 2)"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --arch) arch="$2"; shift 2 ;;
            --clean) clean=1; shift ;;
            -j) jobs="$2"; shift 2 ;;
            *) die "unknown build option: $1" ;;
        esac
    done
    need meson; need ninja
    local bdir; bdir="$(build_dir_for "${arch}")"
    if [[ ${clean} -eq 1 ]]; then rm -rf "${bdir}"; fi

    cd "${ROOT_DIR}"
    if [[ ! -f "${bdir}/build.ninja" ]]; then
        if [[ "${arch}" == "aarch64" ]]; then
            command -v aarch64-linux-gnu-gcc >/dev/null 2>&1 || \
                die "aarch64-linux-gnu-gcc not found (apt-get install gcc-aarch64-linux-gnu)"
            if [[ -n "${SYSROOT:-}" ]]; then
                export PKG_CONFIG_SYSROOT_DIR="${SYSROOT}"
                export PKG_CONFIG_LIBDIR="${SYSROOT}/usr/lib/aarch64-linux-gnu/pkgconfig:${SYSROOT}/usr/lib/pkgconfig:${SYSROOT}/usr/share/pkgconfig"
            else
                log "WARNING: SYSROOT not set; aarch64 target libraries (gnutls, talloc, sqlite3, ...) must be resolvable"
            fi
            log "configuring aarch64 cross build in ${bdir}"
            meson setup "${bdir}" --cross-file cross/aarch64-linux-gnu.ini "${MESON_OPTS[@]}"
        else
            log "configuring native build in ${bdir}"
            meson setup "${bdir}" "${MESON_OPTS[@]}"
        fi
    fi
    log "compiling with ${jobs} jobs"
    ninja -C "${bdir}" -j "${jobs}"
    log "build OK -> ${bdir}"
}

cmd_test() {
    need meson; need python3
    local bdir; bdir="$(build_dir_for native)"
    [[ -f "${bdir}/build.ninja" ]] || die "not built yet: scripts/ntn.sh build"
    ninja -C "${bdir}"
    local created_tuns=()
    cleanup_test_tuns() {
        local d
        for d in "${created_tuns[@]}"; do
            ip link del "${d}" 2>/dev/null || true
        done
    }
    if [[ "$(uname -s)" == "Linux" && $EUID -eq 0 ]]; then
        local spec dev v4 v6
        for spec in \
            "ogstun|10.45.0.1/16|2001:db8:cafe::1/48" \
            "ogstun2|10.46.0.1/16|2001:db8:babe::1/48" \
            "ogstun3|10.47.0.1/16|2001:db8:face::1/48"; do
            IFS='|' read -r dev v4 v6 <<< "${spec}"
            if ! ip link show dev "${dev}" >/dev/null 2>&1; then
                ip tuntap add name "${dev}" mode tun
                created_tuns+=("${dev}")
            fi
            sysctl -q -w "net.ipv6.conf.${dev}.disable_ipv6=0" >/dev/null 2>&1 || true
            ip addr replace "${v4}" dev "${dev}"
            ip addr replace "${v6}" dev "${dev}"
            ip link set "${dev}" up
        done
        trap cleanup_test_tuns RETURN
    fi
    log "C unit / protocol / SQLite integration suites"
    if [[ "$(uname -s)" == "Linux" ]] && ip link show dev ogstun >/dev/null 2>&1 && \
       ip link show dev ogstun2 >/dev/null 2>&1 && ip link show dev ogstun3 >/dev/null 2>&1; then
        meson test -C "${bdir}" --print-errorlogs
    else
        log "note: ogstun/ogstun2/ogstun3 absent (run as root for multi-NF integration suites); running unit + ntn suites"
        meson test -C "${bdir}" --suite unit --suite ntn --print-errorlogs
    fi
    log "Web NMS suite"
    (cd "${ROOT_DIR}/web" && python3 -m unittest discover -s . -p 'test_*.py')
    log "all tests passed"
}

cmd_verify() {
    local profile="${1:-full}"
    [[ $EUID -eq 0 ]] || die "verify needs root (creates TUN devices, binds SIP/Diameter ports)"
    [[ "${profile}" == "full" || "${profile}" == "4g" ]] || die "profile must be full or 4g"
    need python3; need kamailio; need sqlite3
    NTN_BUILD="$(build_dir_for native)" python3 "${ROOT_DIR}/scripts/verify_live_ntn.py" "${profile}"
}

cmd_start() {
    [[ $# -gt 0 ]] || set -- all
    local profile="${1:-}" extra="${2:-}" start_ims=0 label=""
    [[ -n "${profile}" ]] || die "usage: scripts/ntn.sh start [5G|4G|iot|ntn|all] | start 4G all | start iot all"
    profile="$(printf '%s' "${profile}" | tr '[:upper:]' '[:lower:]')"
    extra="$(printf '%s' "${extra}" | tr '[:upper:]' '[:lower:]')"
    case "${profile}" in
        5g|ntn|all)
            [[ $# -eq 1 ]] || die "usage: scripts/ntn.sh start ${profile}"
            start_ims=1
            label="${profile}"
            ;;
        4g|iot)
            if [[ $# -eq 1 ]]; then
                start_ims=0
                label="${profile}"
            elif [[ $# -eq 2 && "${extra}" == "all" ]]; then
                start_ims=1
                label="${profile}-all"
            else
                die "usage: scripts/ntn.sh start ${profile} [all]"
            fi
            ;;
        *) die "unknown start profile: $1 (use 5G, 4G, iot, ntn, all)" ;;
    esac
    [[ $EUID -eq 0 ]] || die "start needs root (TUN devices, privileged ports)"
    if [[ -f "${PIDFILE}" ]] && kill -0 "$(cat "${PIDFILE}")" 2>/dev/null; then
        die "already running (pid $(cat "${PIDFILE}")); use: scripts/ntn.sh stop"
    fi
    mkdir -p "${RUN_DIR}"
    local launcher="${ROOT_DIR}/scripts/start-spaceborne.sh"
    export BUILD_DIR="$(build_dir_for native)"
    export DATA_DIR="${DATA_DIR:-${ROOT_DIR}/data}"
    export LOG_DIR="${LOG_DIR:-${ROOT_DIR}/logs}"
    export PROFILE="${profile}"
    export START_IMS="${start_ims}"
    unset NF_SET CFG_FILE || true
    mkdir -p "${DATA_DIR}" "${LOG_DIR}"
    printf '%s\n' "${label}" >"${RUN_DIR}/ntn.profile"
    setsid bash "${launcher}" </dev/null >"${LOG_DIR}/launcher.log" 2>&1 &
    echo $! >"${PIDFILE}"
    sleep 2
    if kill -0 "$(cat "${PIDFILE}")" 2>/dev/null; then
        log "started ${label} pid=$(cat "${PIDFILE}") logs=${LOG_DIR}"
    else
        rm -f "${PIDFILE}" "${RUN_DIR}/ntn.profile"
        die "launcher exited; see ${LOG_DIR}/launcher.log"
    fi
}

cmd_stop() {
    if [[ ! -f "${PIDFILE}" ]]; then log "not running"; return 0; fi
    local pid; pid="$(cat "${PIDFILE}")"
    if kill -0 "${pid}" 2>/dev/null || kill -0 -- "-${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
        kill -TERM -- "-${pid}" 2>/dev/null || true
        for _ in $(seq 1 20); do
            if ! kill -0 "${pid}" 2>/dev/null && ! kill -0 -- "-${pid}" 2>/dev/null; then
                break
            fi
            sleep 0.25
        done
        if kill -0 "${pid}" 2>/dev/null || kill -0 -- "-${pid}" 2>/dev/null; then
            kill -KILL -- "-${pid}" 2>/dev/null || true
        fi
    fi
    rm -f "${PIDFILE}" "${RUN_DIR}/ntn.profile"
    log "stopped"
}

cmd_status() {
    local profile=""
    if [[ -f "${RUN_DIR}/ntn.profile" ]]; then
        profile="$(cat "${RUN_DIR}/ntn.profile")"
    fi
    if [[ -f "${PIDFILE}" ]] && kill -0 "$(cat "${PIDFILE}")" 2>/dev/null; then
        log "launcher running (pid $(cat "${PIDFILE}")${profile:+, profile=${profile}})"
    else
        log "launcher not running"
    fi
    ps -eo pid,rss,comm | awk '$3 ~ /^open5gs-|^kamailio$/ {printf "  %-8s %7.1f MB  %s\n", $1, $2/1024, $3}'
    if command -v curl >/dev/null 2>&1; then
        if pgrep -x open5gs-mmed >/dev/null 2>&1; then
            curl -fsS --max-time 2 http://127.0.0.1:9091/healthz 2>/dev/null && echo || log "MME admin API (:9091) not reachable"
        fi
        if pgrep -x open5gs-amfd >/dev/null 2>&1; then
            curl -fsS --max-time 2 http://127.0.0.1:9092/healthz 2>/dev/null && echo || log "AMF admin API (:9092) not reachable"
        fi
    fi
}

cmd_logs() {
    local nf="${1:-}" dir="${LOG_DIR:-${ROOT_DIR}/logs}"
    if [[ -n "${nf}" ]]; then tail -n 100 -f "${dir}/${nf}.log"; else tail -n 50 -f "${dir}"/*.log; fi
}

cmd_dist() {
    local arch=native
    if [[ "${1:-}" == "--arch" ]]; then arch="${2:-native}"; fi
    local bdir; bdir="$(build_dir_for "${arch}")"
    [[ -f "${bdir}/build.ninja" ]] || die "not built yet: scripts/ntn.sh build"
    local stage="${ROOT_DIR}/dist/open5gs-ntn-${arch}"
    rm -rf "${stage}"; mkdir -p "${stage}/bin" "${stage}/lib"
    local nf
    for nf in nrf scp udr udm ausf pcf nssf bsf hss pcrf sgwc sgwu upf smf mme amf; do
        if [[ -x "${bdir}/src/${nf}/open5gs-${nf}d" ]]; then
            cp "${bdir}/src/${nf}/open5gs-${nf}d" "${stage}/bin/"
        fi
    done
    find "${bdir}" -name '*.so*' \( -path '*/lib/*' -o -path '*/subprojects/*' \) -type f -exec cp -a {} "${stage}/lib/" \; 2>/dev/null || true
    find "${bdir}" -name 'dict_*.fdx' -type f -exec cp -a {} "${stage}/lib/" \; 2>/dev/null || true
    mkdir -p "${stage}/configs"
    cp -r "${ROOT_DIR}/configs/ntn" "${stage}/configs/ntn"
    mkdir -p "${stage}/scripts" "${stage}/web"
    cp "${ROOT_DIR}"/scripts/start-spaceborne.sh \
       "${ROOT_DIR}"/scripts/ntn.sh "${ROOT_DIR}"/scripts/render_config.py "${stage}/scripts/"
    cp "${ROOT_DIR}"/web/*.py "${ROOT_DIR}"/web/*.html "${ROOT_DIR}"/web/*.js "${ROOT_DIR}"/web/*.css "${stage}/web/" 2>/dev/null || true
    rm -f "${stage}"/web/test_*.py
    if [[ -f "${ROOT_DIR}/web/satellite.png" ]]; then
        cp "${ROOT_DIR}/web/satellite.png" "${stage}/web/"
    fi
    if [[ -d "${ROOT_DIR}/web/assets" ]]; then
        cp -r "${ROOT_DIR}/web/assets" "${stage}/web/assets"
    fi
    # runtime layout expected by the launcher: <root>/build/src/<nf>/open5gs-<nf>d
    local n
    for n in "${stage}"/bin/open5gs-*d; do
        nf="$(basename "${n}")"; nf="${nf#open5gs-}"; nf="${nf%d}"
        mkdir -p "${stage}/build/src/${nf}"; ln -sf "../../../bin/open5gs-${nf}d" "${stage}/build/src/${nf}/open5gs-${nf}d"
    done
    tar -C "${ROOT_DIR}/dist" -czf "${ROOT_DIR}/dist/open5gs-ntn-${arch}.tar.gz" "open5gs-ntn-${arch}"
    log "package: dist/open5gs-ntn-${arch}.tar.gz (set LD_LIBRARY_PATH=<root>/lib on the target)"
}

cmd_clean() {
    cmd_stop || true
    rm -rf "${ROOT_DIR}/build" "${ROOT_DIR}/build-aarch64" "${ROOT_DIR}/dist" "${ROOT_DIR}/runtime_verify" "${RUN_DIR}"
    log "cleaned"
}

main() {
    local c="${1:-help}"; shift || true
    case "${c}" in
        deps)   cmd_deps "$@" ;;
        build)  cmd_build "$@" ;;
        test)   cmd_test "$@" ;;
        verify) cmd_verify "$@" ;;
        start)  cmd_start "$@" ;;
        stop)   cmd_stop "$@" ;;
        status) cmd_status "$@" ;;
        logs)   cmd_logs "$@" ;;
        dist)   cmd_dist "$@" ;;
        clean)  cmd_clean "$@" ;;
        help|-h|--help) usage ;;
        *) usage; exit 2 ;;
    esac
}
main "$@"
