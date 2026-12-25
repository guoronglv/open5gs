#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Render the runtime configuration of Open5GS-NTN from the Web NMS settings.

The Web NMS stores its settings in the `core_settings` table of epc.db
(key = "<section>.<name>"). This tool overlays them onto the shipped templates
and writes the files the daemons actually read:

    <out>/nf.yaml         Open5GS NF configuration (MME/AMF/SMF/UPF/...)
    <out>/kamailio.cfg    Kamailio Lite IMS
    <out>/rtpengine.conf  RTPEngine
    <out>/ntn.env         shell variables for the launcher (PCSCF_IP, ...)

The YAML template is the single source of truth: settings that are absent from
the database keep the template value, and `--dump-defaults` prints the current
template values in Web NMS form so the console always shows what is running.

Python 3.6+, standard library only.
"""
import argparse
import json
import os
import re
import sqlite3
import sys

# ------------------------------------------------------------------ YAML edit
_INLINE = re.compile(r"^(\s*(?:-\s+)*)([A-Za-z0-9_.\-]+):(.*)$")


def _adj_indent(line):
    """Indent of the key; each leading '- ' counts as its own columns."""
    rest = line.lstrip(" ")
    ind = len(line) - len(rest)
    while rest.startswith("- "):
        ind += 2
        nxt = rest[2:]
        pad = len(nxt) - len(nxt.lstrip(" "))
        ind += pad
        rest = nxt.lstrip(" ")
    return ind


def _key_of(line):
    m = _INLINE.match(line.rstrip("\r\n"))
    return m.group(2) if m else None


def _blank(line):
    s = line.strip()
    return not s or s.startswith("#")


def _find(lines, start, end, key):
    child = None
    for i in range(start, end):
        if _blank(lines[i]):
            continue
        ind = _adj_indent(lines[i])
        if child is None:
            child = ind
        if ind < child:
            break
        if ind == child and _key_of(lines[i]) == key:
            return i
    return None


def _block_end(lines, idx, end):
    base = _adj_indent(lines[idx])
    j = idx + 1
    while j < end:
        if not _blank(lines[j]) and _adj_indent(lines[j]) <= base:
            break
        j += 1
    while j > idx + 1 and _blank(lines[j - 1]):
        j -= 1
    return j


def _walk(lines, path):
    """Return (idx_of_last_key or None, parent_start, parent_end, depth_reached)."""
    start, end = 0, len(lines)
    idx = None
    for depth, key in enumerate(path):
        idx = _find(lines, start, end, key)
        if idx is None:
            return None, start, end, depth
        if depth < len(path) - 1:
            start, end = idx + 1, _block_end(lines, idx, end)
    return idx, start, end, len(path) - 1


def yaml_get(lines, path):
    idx, _s, _e, _d = _walk(lines, path)
    if idx is None:
        return None
    m = _INLINE.match(lines[idx].rstrip("\r\n"))
    val = m.group(3).split(" #")[0].strip()
    return val if val != "" else None


def yaml_set(lines, path, value, create=False):
    idx, start, end, depth = _walk(lines, path)
    if idx is None:
        if create and depth == len(path) - 1:
            if depth == 0:
                lines.append("%s: %s\n" % (path[0], value))
                return True
            child = 2
            for i in range(start, end):
                if not _blank(lines[i]):
                    child = _adj_indent(lines[i])
                    break
            last = end
            while last > start and _blank(lines[last - 1]):
                last -= 1
            lines.insert(last, "%s%s: %s\n" % (" " * child, path[-1], value))
            return True
        return False
    m = _INLINE.match(lines[idx].rstrip("\r\n"))
    lines[idx] = "%s%s: %s\n" % (m.group(1), m.group(2), value)
    return True


def _first_list_item(lines, path):
    idx, _s, _e, _d = _walk(lines, path)
    if idx is None:
        return None, None
    end = _block_end(lines, idx, len(lines))
    for i in range(idx + 1, end):
        m = re.match(r"^(\s*-\s+)(\S+)\s*$", lines[i])
        if m:
            return i, m
    return None, None


# --------------------------------------------------------- setting <-> YAML map
# (setting key, yaml path, kind, create-if-missing)
SCALARS = (
    ("mme.mme_name", ("mme", "mme_name"), "str", False),
    ("mme.ntn_enabled", ("mme", "ntn", "enabled"), "bool", True),
    ("mme.ntn_orbit", ("mme", "ntn", "orbit"), "str", True),
    ("mme.ntn_altitude_km", ("mme", "ntn", "altitude_km"), "int", True),
    ("mme.ntn_rtt_margin_s", ("mme", "ntn", "rtt_margin_s"), "int", True),
    ("mme.ntn_regenerative", ("mme", "ntn", "regenerative_payload"), "bool", True),
    ("mme.leo_enb_ttl_s", ("mme", "ntn", "leo_enb_ttl_s"), "int", True),
    ("mme.smart_paging", ("mme", "ntn", "smart_paging"), "bool", True),
    ("mme.strict_tac_check", ("mme", "ntn", "strict_tac_check"), "bool", True),
    ("mme.rohc_enable", ("mme", "ntn", "rohc_enable"), "bool", True),
    ("mme.rohc_max_cid", ("mme", "ntn", "rohc_max_cid"), "int", True),
    ("mme.non_ip_mtu", ("mme", "ntn", "non_ip_mtu"), "int", True),
    ("mme.splmn_rate_ctrl_ul", ("mme", "ntn", "splmn_rate_ctrl_ul"), "int", True),
    ("mme.apn_rate_ctrl_pkts", ("mme", "ntn", "apn_rate_ctrl_pkts"), "int", True),
    ("mme.apn_rate_ctrl_window_s", ("mme", "ntn", "apn_rate_ctrl_window_s"), "int", True),
    ("mme.psm_enable", ("mme", "ntn", "psm", "psm_enable"), "bool", True),
    ("mme.psm_max_t3324_s", ("mme", "ntn", "psm", "max_t3324_s"), "int", True),
    ("mme.psm_min_t3412_ext_s", ("mme", "ntn", "psm", "min_t3412_ext_s"), "int", True),
    ("mme.psm_max_t3412_ext_s", ("mme", "ntn", "psm", "max_t3412_ext_s"), "int", True),
    ("mme.edrx_enable", ("mme", "ntn", "psm", "edrx_enable"), "bool", True),
    ("mme.edrx_max_cycle_idx", ("mme", "ntn", "psm", "edrx_max_cycle_idx"), "int", True),
    ("mme.edrx_max_ptw_idx", ("mme", "ntn", "psm", "edrx_max_ptw_idx"), "int", True),
    ("mme.scef_enable", ("mme", "ntn", "scef", "enable"), "bool", True),
    ("mme.scef_transport", ("mme", "ntn", "scef", "transport"), "str", True),
    ("mme.scef_bind_addr", ("mme", "ntn", "scef", "bind_addr"), "str", True),
    ("mme.scef_bind_port", ("mme", "ntn", "scef", "bind_port"), "int", True),
    ("mme.scef_peer_addr", ("mme", "ntn", "scef", "peer_addr"), "str", True),
    ("mme.scef_peer_port", ("mme", "ntn", "scef", "peer_port"), "int", True),
    ("amf.amf_name", ("amf", "amf_name"), "str", False),
    ("amf.region", ("amf", "guami", "amf_id", "region"), "int", False),
    ("amf.set", ("amf", "guami", "amf_id", "set"), "int", False),
    ("amf.slice_sst", ("amf", "plmn_support", "s_nssai", "sst"), "int", False),
    ("amf.ntn_enabled", ("amf", "ntn", "enabled"), "bool", True),
    ("amf.ntn_orbit", ("amf", "ntn", "orbit"), "str", True),
    ("amf.ntn_altitude_km", ("amf", "ntn", "altitude_km"), "int", True),
    ("amf.ntn_rtt_margin_s", ("amf", "ntn", "rtt_margin_s"), "int", True),
    ("amf.nas_sms_enable", ("amf", "ntn", "sms", "enable"), "bool", True),
    ("spgw.inter_apn_isolation", ("upf", "ntn", "inter_apn_isolation"), "bool", True),
    ("spgw.default_ue_isolation", ("upf", "ntn", "default_ue_isolation"), "bool", True),
)

IMS_DEFAULTS = {
    "ims.domain": "",              # empty = derive from MCC/MNC
    "ims.pcscf_ip": "10.46.0.1",
    "ims.sip_port": "5060",
    "ims.local_call": "true",
    "ims.sms_bridge": "true",
    "ims.rx_enable": "false",
    "ims.rtpengine_port": "2223",
    "ims.sip_fr_timer_ms": "5000",
    "ims.sip_fr_inv_timer_ms": "45000",
    "ims.reg_expires": "3600",
}


def _bool(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _conv(kind, raw):
    if kind == "bool":
        return "true" if _bool(raw) else "false"
    if kind == "int":
        return str(int(str(raw).strip(), 0))
    return str(raw).strip()


def _order(preferred, default, null_name, allow_null):
    seq = [preferred] + [x for x in default if x != preferred]
    if allow_null and null_name not in seq:
        seq.append(null_name)
    if not allow_null and preferred != null_name:
        seq = [x for x in seq if x != null_name]
    return "[ " + ", ".join(seq) + " ]"


def _list(raw):
    if raw is None:
        return []
    return [t.strip() for t in raw.strip().strip("[]").split(",") if t.strip()]


def _nf_block(lines, nf):
    start = None
    for i, ln in enumerate(lines):
        if re.match(r"^%s:\s*$" % re.escape(nf), ln):
            start = i + 1
            break
    if start is None:
        return []
    end = len(lines)
    for i in range(start, len(lines)):
        if lines[i].strip() and not lines[i].startswith(" ") and not lines[i].startswith("#"):
            end = i
            break
    return lines[start:end]


def _session_pools(lines, nf):
    pools = []
    block = _nf_block(lines, nf)
    in_session = False
    cur = None
    for ln in block:
        if re.match(r"^  session:\s*$", ln):
            in_session = True
            continue
        if in_session and re.match(r"^  [A-Za-z0-9_.\-]+:", ln):
            break
        if not in_session:
            continue
        m = re.match(r"^    - subnet:\s*(\S+)\s*$", ln)
        if m:
            if cur:
                pools.append(cur)
            cur = {"subnet": m.group(1)}
            continue
        if cur is None:
            continue
        m = re.match(r"^      (gateway|dnn|dev):\s*(\S+)\s*$", ln)
        if m:
            cur[m.group(1)] = m.group(2)
    if cur:
        pools.append(cur)
    return pools


def _dns_addrs(lines):
    v4, v6 = [], []
    block = _nf_block(lines, "smf")
    in_dns = False
    for ln in block:
        if re.match(r"^  dns:\s*$", ln):
            in_dns = True
            continue
        if in_dns and re.match(r"^  [A-Za-z0-9_.\-]+:", ln):
            break
        if not in_dns:
            continue
        m = re.match(r"^    -\s+(\S+)\s*$", ln)
        if not m:
            continue
        addr = m.group(1)
        if ":" in addr:
            v6.append(addr)
        else:
            v4.append(addr)
    return v4, v6


def _v6_64(prefix):
    text = (prefix or "").split("/")[0].strip()
    return text


def _isolated_apns(lines):
    names = []
    block = _nf_block(lines, "upf")
    in_list = False
    for ln in block:
        if re.match(r"^    isolated_apns:\s*$", ln):
            in_list = True
            continue
        if in_list:
            m = re.match(r"^      -\s+(\S+)\s*$", ln)
            if m:
                names.append(m.group(1))
                continue
            if ln.strip() and not ln.strip().startswith("#"):
                break
    return names


def derive_domain(s):
    dom = (s.get("ims.domain") or "").strip()
    if dom:
        return dom
    mcc = (s.get("mme.mcc") or "901").strip()
    mnc = (s.get("mme.mnc") or "70").strip().zfill(3)
    return "ims.mnc%s.mcc%s.3gppnetwork.org" % (mnc, mcc)


# ------------------------------------------------------------- defaults dump
def dump_defaults(template_text):
    """Current template values expressed as Web NMS settings."""
    lines = template_text.splitlines(True)
    d = {}
    for key, path, kind, _c in SCALARS:
        raw = yaml_get(lines, path)
        if raw is not None:
            d[key] = _conv(kind, raw)
    for ln in lines:
        m = re.match(r"^\s+mcc:\s*(\d+)\s*$", ln)
        if m and "mme.mcc" not in d:
            d["mme.mcc"] = m.group(1).zfill(3)
        m = re.match(r"^\s+mnc:\s*(\d+)\s*$", ln)
        if m and "mme.mnc" not in d:
            d["mme.mnc"] = m.group(1)
    for src, key in (("mme_gid", "mme.mme_group"), ("mme_code", "mme.mme_code")):
        raw = yaml_get(lines, ("mme", "gummei", src))
        if raw is not None:
            d[key] = ("0x%04x" if src == "mme_gid" else "0x%02x") % int(raw, 0)
    tacs = _list(yaml_get(lines, ("mme", "tai", "tac")))
    if tacs:
        d["mme.tac"] = "0x%04x" % int(tacs[0], 0)
        d["mme.tac_list"] = ";".join(str(int(t, 0)) for t in tacs[1:])
    amf_tacs = _list(yaml_get(lines, ("amf", "tai", "tac")))
    if amf_tacs:
        d["amf.tac_list"] = ";".join(str(int(t, 0)) for t in amf_tacs)
    ciph = _list(yaml_get(lines, ("mme", "security", "ciphering_order")))
    if ciph:
        d["mme.encryption_algo"] = ciph[0]
        d["mme.allow_null_cipher"] = "true" if "EEA0" in ciph else "false"
    integ = _list(yaml_get(lines, ("mme", "security", "integrity_order")))
    if integ:
        d["mme.integrity_algo"] = integ[0]
    nea = _list(yaml_get(lines, ("amf", "security", "ciphering_order")))
    if nea:
        d["amf.nea_algo"] = nea[0]
        d["amf.allow_null_cipher"] = "true" if "NEA0" in nea else "false"
    nia = _list(yaml_get(lines, ("amf", "security", "integrity_order")))
    if nia:
        d["amf.nia_algo"] = nia[0]
    for key, path in (("ims.mme_sms_port", ("mme", "ntn", "sms", "sip_bind_port")),
                      ("amf.nas_sms_port", ("amf", "ntn", "sms", "sip_bind_port")),
                      ("ims.sip_port", ("mme", "ntn", "sms", "sip_ims_peer_port"))):
        raw = yaml_get(lines, path)
        if raw is not None:
            d[key] = str(int(raw, 0))
    i, m = _first_list_item(lines, ("smf", "p-cscf"))
    if m:
        d["ims.pcscf_ip"] = m.group(2)

    s1ap = yaml_get(lines, ("mme", "s1ap", "server", "address"))
    if s1ap:
        d["mme.mme_bind_addr"] = s1ap
    gtpu = yaml_get(lines, ("upf", "gtpu", "server", "address")) or yaml_get(
        lines, ("sgwu", "gtpu", "server", "address"))
    if gtpu:
        d["spgw.gtpu_bind_addr"] = gtpu
    admin_addr = yaml_get(lines, ("mme", "ntn", "admin_bind_addr"))
    if admin_addr:
        d["metrics.bind_addr"] = admin_addr
    admin_port = yaml_get(lines, ("mme", "ntn", "admin_port"))
    if admin_port:
        d["metrics.port"] = str(int(admin_port, 0))
    origin_host = yaml_get(lines, ("mme", "ntn", "scef", "origin_host"))
    if origin_host:
        d["mme.scef_origin_host"] = origin_host
    origin_realm = yaml_get(lines, ("mme", "ntn", "scef", "origin_realm"))
    if origin_realm:
        d["mme.scef_origin_realm"] = origin_realm
    max_ue = yaml_get(lines, ("global", "max", "ue"))
    if max_ue:
        d["spgw.ue_ip_pool_size"] = str(int(max_ue, 0))

    dns4, dns6 = _dns_addrs(lines)
    if dns4:
        d["mme.dns_addr"] = dns4[0]
    if dns6:
        d["mme.dns_ipv6_addr"] = dns6[0]

    pools = _session_pools(lines, "upf") or _session_pools(lines, "smf")
    v4 = [p for p in pools if p.get("dnn") and ":" not in p.get("subnet", "")]
    v6 = [p for p in pools if p.get("dnn") and ":" in p.get("subnet", "")]
    if v4:
        primary = v4[0]
        d["mme.apn"] = primary["dnn"]
        if primary.get("gateway"):
            d["spgw.sgi_if_addr"] = primary["gateway"]
        if primary.get("dev"):
            d["spgw.sgi_if_name"] = primary["dev"]
        extras = []
        seen = {primary["dnn"]}
        isolated = set(_isolated_apns(lines))
        for pool in v4[1:]:
            name = pool["dnn"]
            if name in seen:
                continue
            seen.add(name)
            item = "%s:%s" % (name, pool["subnet"])
            v6_match = next((x for x in v6 if x.get("dnn") == name), None)
            if v6_match:
                item += ":%s/64" % _v6_64(v6_match["subnet"])
            item += ":isolate_ues=%d" % (1 if name in isolated else 0)
            extras.append(item)
        d["spgw.apn_profiles"] = ";".join(extras)
        v6_primary = next((x for x in v6 if x.get("dnn") == primary["dnn"]), None)
        if v6_primary:
            d["spgw.sgi_ipv6_prefix"] = _v6_64(v6_primary["subnet"])

    for k, v in IMS_DEFAULTS.items():
        d.setdefault(k, v)
    return d


# ------------------------------------------------------------------ rendering
def render_nf_yaml(text, s, data_dir, log_dir, fdx_resolver):
    lines = text.splitlines(True)
    notes = []

    def put(path, value, create=False):
        if not yaml_set(lines, path, value, create):
            notes.append("template has no %s" % ".".join(path))

    def has(key):
        return key in s and str(s[key]).strip() != ""

    # PLMN: every plmn_id block (MME gummei/tai, AMF guami/tai/plmn_support)
    if has("mme.mcc") and has("mme.mnc"):
        mcc, mnc = int(s["mme.mcc"]), int(s["mme.mnc"])
        for i, ln in enumerate(lines):
            m = re.match(r"^(\s+)mcc:\s*\d+\s*$", ln)
            if m:
                lines[i] = "%smcc: %d\n" % (m.group(1), mcc)
            m = re.match(r"^(\s+)mnc:\s*\d+\s*$", ln)
            if m:
                lines[i] = "%smnc: %d\n" % (m.group(1), mnc)

    for key, path, kind, create in SCALARS:
        if has(key):
            put(path, _conv(kind, s[key]), create)

    if has("mme.mme_group"):
        put(("mme", "gummei", "mme_gid"), int(s["mme.mme_group"], 0))
    if has("mme.mme_code"):
        put(("mme", "gummei", "mme_code"), int(s["mme.mme_code"], 0))
    tacs = []
    if has("mme.tac"):
        tacs.append(int(s["mme.tac"], 0))
    for tok in re.split(r"[,;]", s.get("mme.tac_list", "")):
        if tok.strip():
            v = int(tok.strip(), 0)
            if v not in tacs:
                tacs.append(v)
    if tacs:
        put(("mme", "tai", "tac"), "[ " + ", ".join(str(t) for t in tacs) + " ]")
    if has("mme.encryption_algo") or has("mme.allow_null_cipher"):
        put(("mme", "security", "ciphering_order"),
            _order(s.get("mme.encryption_algo", "EEA2"), ["EEA2", "EEA1"], "EEA0",
                   _bool(s.get("mme.allow_null_cipher", "false"))))
    if has("mme.integrity_algo"):
        put(("mme", "security", "integrity_order"),
            _order(s["mme.integrity_algo"], ["EIA2", "EIA1"], "EIA0", False))

    if has("amf.tac_list"):
        toks = [int(t.strip(), 0) for t in re.split(r"[,;]", s["amf.tac_list"]) if t.strip()]
        if toks:
            put(("amf", "tai", "tac"), "[ " + ", ".join(str(t) for t in toks) + " ]")
    if has("amf.slice_sst"):
        put(("nssf", "sbi", "client", "nsi", "s_nssai", "sst"), int(s["amf.slice_sst"]))
    if has("amf.nea_algo") or has("amf.allow_null_cipher"):
        put(("amf", "security", "ciphering_order"),
            _order(s.get("amf.nea_algo", "NEA2"), ["NEA2", "NEA1"], "NEA0",
                   _bool(s.get("amf.allow_null_cipher", "false"))))
    if has("amf.nia_algo"):
        put(("amf", "security", "integrity_order"),
            _order(s["amf.nia_algo"], ["NIA2", "NIA1"], "NIA0", False))

    # IMS-linked SMS bridge endpoints (MME <-> Kamailio <-> AMF)
    domain = derive_domain(s)
    sip_port = int(s.get("ims.sip_port") or IMS_DEFAULTS["ims.sip_port"])
    mme_sms = int(s.get("ims.mme_sms_port") or 5090)
    amf_sms = int(s.get("amf.nas_sms_port") or 5091)
    for who, own, alt in (("mme", mme_sms, amf_sms), ("amf", amf_sms, mme_sms)):
        put((who, "ntn", "sms", "ims_domain"), domain, True)
        put((who, "ntn", "sms", "sip_bind_port"), own, True)
        put((who, "ntn", "sms", "sip_alt_nas_port"), alt, True)
        put((who, "ntn", "sms", "sip_ims_peer_port"), sip_port, True)

    pcscf = (s.get("ims.pcscf_ip") or "").strip()
    if pcscf:
        i, m = _first_list_item(lines, ("smf", "p-cscf"))
        if m:
            lines[i] = "%s%s\n" % (m.group(1), pcscf)
        else:
            notes.append("template has no smf.p-cscf list")

    out = "".join(lines)
    out = out.replace("/var/lib/open5gs-ntn", data_dir).replace("/var/log/open5gs-ntn", log_dir)
    for fdx in ("dict_rfc5777", "dict_mip6i", "dict_nasreq", "dict_nas_mipv6",
                "dict_dcca", "dict_dcca_3gpp"):
        out = out.replace("module: %s.fdx" % fdx, "module: %s" % fdx_resolver(fdx + ".fdx"))
    return out, notes


def render_kamailio(text, s, data_dir, cdp_xml):
    flags = []
    if _bool(s.get("ims.local_call", "true")):
        flags.append("WITH_LOCAL_CALL")
    if _bool(s.get("ims.sms_bridge", "true")):
        flags.append("WITH_SMS_BRIDGE")
    if _bool(s.get("ims.rx_enable", "false")):
        flags.append("WITH_RX")

    def num(key, default):
        return str(int(s.get(key) or default))

    tokens = {
        "IMS_DOMAIN": derive_domain(s),
        "PCSCF_IP": (s.get("ims.pcscf_ip") or IMS_DEFAULTS["ims.pcscf_ip"]).strip(),
        "SIP_PORT": num("ims.sip_port", 5060),
        "RTPENGINE_PORT": num("ims.rtpengine_port", 2223),
        "FR_TIMER": num("ims.sip_fr_timer_ms", 5000),
        "FR_INV_TIMER": num("ims.sip_fr_inv_timer_ms", 45000),
        "DEFAULT_EXPIRES": num("ims.reg_expires", 3600),
        "MME_SMS_PORT": num("ims.mme_sms_port", 5090),
        "AMF_SMS_PORT": num("amf.nas_sms_port", 5091),
    }
    for k, v in tokens.items():
        text = text.replace("@%s@" % k, v)
    text = text.replace("/var/lib/open5gs-ntn", data_dir)
    text = text.replace("/etc/open5gs-ntn/ims/cdp-ntn.xml", cdp_xml)
    defines = "".join("#!define %s\n" % f for f in flags)
    head, _, rest = text.partition("\n")      # '#!KAMAILIO' must stay first
    return head + "\n" + defines + rest, tokens, flags


def load_settings(db_path):
    values = {}
    if not db_path or not os.path.isfile(db_path):
        return values
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True, timeout=5)
        try:
            for k, v in conn.execute("SELECT key, value FROM core_settings"):
                values[k] = v
        finally:
            conn.close()
    except sqlite3.Error as exc:
        sys.stderr.write("render_config: cannot read settings (%s); using template values\n" % exc)
        return {}
    if values.get("ntn.saved") != "1":
        return {}
    if "mme.mme_name" not in values and values.get("mme.name"):
        values["mme.mme_name"] = values["mme.name"]
    return values


def main():
    ap = argparse.ArgumentParser(description="Render Open5GS-NTN runtime config from Web NMS settings")
    ap.add_argument("--db", help="epc.db holding the core_settings table")
    ap.add_argument("--template", required=True, help="NF YAML template")
    ap.add_argument("--dump-defaults", action="store_true",
                    help="print the template's current values as Web NMS settings (JSON) and exit")
    ap.add_argument("--ims-dir")
    ap.add_argument("--out-dir")
    ap.add_argument("--data-dir")
    ap.add_argument("--log-dir")
    ap.add_argument("--fdx-dir", action="append", default=[],
                    help="directory searched (recursively) for freeDiameter .fdx files")
    args = ap.parse_args()

    with open(args.template, encoding="utf-8") as fh:
        template = fh.read()
    if args.dump_defaults:
        json.dump(dump_defaults(template), sys.stdout, sort_keys=True)
        return 0
    for need in ("ims_dir", "out_dir", "data_dir", "log_dir"):
        if not getattr(args, need):
            ap.error("--%s is required" % need.replace("_", "-"))

    def resolve_fdx(name):
        for base in args.fdx_dir:
            for root, _dirs, files in os.walk(base, followlinks=True):
                if name in files:
                    return os.path.join(root, name)
        sys.stderr.write("render_config: freeDiameter extension %s not found\n" % name)
        sys.exit(1)

    s = load_settings(args.db)
    os.makedirs(args.out_dir, exist_ok=True)

    nf, notes = render_nf_yaml(template, s, args.data_dir, args.log_dir, resolve_fdx)
    with open(os.path.join(args.out_dir, "nf.yaml"), "w", encoding="utf-8") as fh:
        fh.write(nf)

    cdp = os.path.join(args.ims_dir, "cdp-ntn.xml")
    with open(os.path.join(args.ims_dir, "kamailio-ntn-ims.cfg"), encoding="utf-8") as fh:
        kam, tokens, flags = render_kamailio(fh.read(), s, args.data_dir, cdp)
    with open(os.path.join(args.out_dir, "kamailio.cfg"), "w", encoding="utf-8") as fh:
        fh.write(kam)

    with open(os.path.join(args.ims_dir, "rtpengine-ntn.conf"), encoding="utf-8") as fh:
        rtp = fh.read()
    for k in ("PCSCF_IP", "RTPENGINE_PORT"):
        rtp = rtp.replace("@%s@" % k, tokens[k])
    with open(os.path.join(args.out_dir, "rtpengine.conf"), "w", encoding="utf-8") as fh:
        fh.write(rtp)

    with open(os.path.join(args.out_dir, "ntn.env"), "w", encoding="utf-8") as fh:
        fh.write("PCSCF_IP=%s\nSIP_PORT=%s\nIMS_DOMAIN=%s\n" % (
            tokens["PCSCF_IP"], tokens["SIP_PORT"], tokens["IMS_DOMAIN"]))

    print("render_config: %d settings from DB, IMS flags=%s" % (len(s), ",".join(flags) or "-"))
    for n in notes:
        sys.stderr.write("render_config: note: %s\n" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
