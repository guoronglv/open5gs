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
import ipaddress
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
    ("mme.scef_origin_host", ("mme", "ntn", "scef", "origin_host"), "str", True),
    ("mme.scef_origin_realm", ("mme", "ntn", "scef", "origin_realm"), "str", True),
    ("mme.scef_bind_addr", ("mme", "ntn", "scef", "bind_addr"), "str", True),
    ("mme.scef_bind_port", ("mme", "ntn", "scef", "bind_port"), "int", True),
    ("mme.scef_peer_addr", ("mme", "ntn", "scef", "peer_addr"), "str", True),
    ("mme.scef_peer_port", ("mme", "ntn", "scef", "peer_port"), "int", True),
    ("metrics.bind_addr", ("mme", "ntn", "admin_bind_addr"), "str", True),
    ("metrics.port", ("mme", "ntn", "admin_port"), "int", True),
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
    ("spgw.strict_apn_match", ("upf", "ntn", "strict_apn_match"), "bool", True),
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


def _reconstruct_subnet(gateway, capacity):
    gw = ipaddress.IPv4Address(str(gateway).strip())
    cap = int(capacity)
    for prefix in range(24, 7, -1):
        net = ipaddress.ip_network("%s/%d" % (gw, prefix), strict=False)
        if net.network_address < gw and int(gw) + cap < int(net.broadcast_address):
            return net
    raise ValueError("invalid SGi pool: %s / %s" % (gateway, capacity))


def _parse_apn_profiles(raw):
    out = []
    if not raw:
        return out
    for item in raw.split(";"):
        item = item.strip()
        if not item:
            continue
        c1 = item.find(":")
        if c1 <= 0:
            continue
        c2 = item.find(":", c1 + 1)
        name = item[:c1].strip()
        cidr = (item[c1 + 1:] if c2 == -1 else item[c1 + 1:c2]).strip()
        rest = "" if c2 == -1 else item[c2 + 1:].strip()
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            continue
        isolate = False
        rest_no_iso = rest
        while rest_no_iso:
            m = re.search(r"(?:^|:)(isolate(?:_ues)?=([^:]+))(?=:|$)", rest_no_iso, flags=re.IGNORECASE)
            if not m:
                break
            kv = m.group(2).strip().lower()
            isolate = kv in ("1", "true", "yes", "on")
            sidx, eidx = m.start(1), m.end(1)
            if sidx > 0 and rest_no_iso[sidx - 1] == ":":
                sidx -= 1
            elif eidx < len(rest_no_iso) and rest_no_iso[eidx] == ":":
                eidx += 1
            rest_no_iso = (rest_no_iso[:sidx] + rest_no_iso[eidx:]).strip()
        v6_net = None
        if rest_no_iso:
            v6_tok = rest_no_iso[5:].strip() if rest_no_iso.lower().startswith("ipv6=") else rest_no_iso.strip()
            try:
                v6_net = ipaddress.IPv6Network(v6_tok if "/" in v6_tok else v6_tok + "/64", strict=False)
            except ValueError:
                v6_net = None
        out.append({"dnn": name, "net": net, "v6_net": v6_net, "isolate": isolate})
    return out


def _replace_nf_subblock(lines, nf, subkey, new_sub_lines):
    nf_idx = None
    for i, ln in enumerate(lines):
        if re.match(r"^%s:\s*$" % re.escape(nf), ln):
            nf_idx = i
            break
    if nf_idx is None:
        return False
    nf_end = len(lines)
    for i in range(nf_idx + 1, len(lines)):
        if lines[i].strip() and not lines[i].startswith(" ") and not lines[i].startswith("#"):
            nf_end = i
            break
    sub_idx = _find(lines, nf_idx + 1, nf_end, subkey)
    if sub_idx is None:
        return False
    sub_end = _block_end(lines, sub_idx, nf_end)
    lines[sub_idx:sub_end] = new_sub_lines
    return True


def _replace_upf_isolated_apns(lines, names):
    idx, _s, _e, _d = _walk(lines, ("upf", "ntn", "isolated_apns"))
    if idx is None:
        ntn_idx, _s2, _e2, _d2 = _walk(lines, ("upf", "ntn"))
        if ntn_idx is None:
            return False
        ntn_end = _block_end(lines, ntn_idx, len(lines))
        block = ["    isolated_apns:\n"] + ["      - %s\n" % n for n in names]
        lines[ntn_end:ntn_end] = block
        return True
    end = _block_end(lines, idx, len(lines))
    block = ["    isolated_apns:\n"] + ["      - %s\n" % n for n in names] if names else ["    isolated_apns: []\n"]
    lines[idx:end] = block
    return True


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
    is_4g_only = _bool(yaml_get(lines, ("global", "parameter", "no_amf")) or "false")
    if is_4g_only:
        gtpu = yaml_get(lines, ("sgwu", "gtpu", "server", "address")) or yaml_get(
            lines, ("upf", "gtpu", "server", "address"))
    else:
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
        try:
            pnet = ipaddress.IPv4Network(primary["subnet"], strict=False)
            pgw = ipaddress.IPv4Address(primary.get("gateway") or (int(pnet.network_address) + 1))
            d["spgw.ue_ip_pool_size"] = str(min(1048574, max(1, int(pnet.broadcast_address) - int(pgw) - 1)))
        except ValueError:
            pass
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
    tpl_defaults = dump_defaults(text)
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

    if has("mme.mme_bind_addr"):
        put(("mme", "s1ap", "server", "address"), s["mme.mme_bind_addr"].strip())

    if has("spgw.gtpu_bind_addr"):
        gtpu_addr = s["spgw.gtpu_bind_addr"].strip()
        tpl_upf_gtpu = yaml_get(lines, ("upf", "gtpu", "server", "address"))
        tpl_sgwu_gtpu = yaml_get(lines, ("sgwu", "gtpu", "server", "address"))
        is_4g_only = _bool(yaml_get(lines, ("global", "parameter", "no_amf")) or "false")
        if tpl_upf_gtpu and tpl_sgwu_gtpu:
            # Avoid single-host UDP 2152 bind conflict when both SGW-U and UPF run together
            if is_4g_only:
                if gtpu_addr != tpl_upf_gtpu:
                    put(("sgwu", "gtpu", "server", "address"), gtpu_addr)
            else:
                if gtpu_addr != tpl_sgwu_gtpu:
                    put(("upf", "gtpu", "server", "address"), gtpu_addr)
        elif tpl_upf_gtpu:
            put(("upf", "gtpu", "server", "address"), gtpu_addr)
        elif tpl_sgwu_gtpu:
            put(("sgwu", "gtpu", "server", "address"), gtpu_addr)

    if has("mme.dns_addr") or has("mme.dns_ipv6_addr"):
        dns_idx, _ds, _de, _dd = _walk(lines, ("smf", "dns"))
        if dns_idx is not None:
            old_v4, old_v6 = _dns_addrs(lines)
            new_v4 = ([s["mme.dns_addr"].strip()] + [x for x in old_v4[1:] if x != s["mme.dns_addr"].strip()]
                      if has("mme.dns_addr") else old_v4)
            new_v6 = ([s["mme.dns_ipv6_addr"].strip()] + [x for x in old_v6[1:] if x != s["mme.dns_ipv6_addr"].strip()]
                      if has("mme.dns_ipv6_addr") else old_v6)
            if new_v4 or new_v6:
                dns_end = _block_end(lines, dns_idx, len(lines))
                lines[dns_idx:dns_end] = ["  dns:\n"] + ["    - %s\n" % a for a in (new_v4 + new_v6)]

    pool_keys = ("mme.apn", "spgw.sgi_if_addr", "spgw.sgi_if_name",
                 "spgw.sgi_ipv6_prefix", "spgw.ue_ip_pool_size", "spgw.apn_profiles")
    pool_modified = False
    for pk in pool_keys:
        if pk not in s:
            continue
        sv = str(s[pk]).strip()
        tv = str(tpl_defaults.get(pk, "")).strip()
        if pk == "spgw.sgi_ipv6_prefix":
            sv, tv = _v6_64(sv), _v6_64(tv)
        if sv != tv:
            pool_modified = True
            break

    if pool_modified:
        try:
            orig_upf = _session_pools(lines, "upf")
            orig_dev = {}
            orig_v6_by_dnn = {}
            for p in orig_upf:
                dn = p.get("dnn")
                if not dn:
                    continue
                if p.get("dev") and dn not in orig_dev:
                    orig_dev[dn] = p["dev"]
                if ":" in p.get("subnet", "") and dn not in orig_v6_by_dnn:
                    orig_v6_by_dnn[dn] = p
            apn_main = (s.get("mme.apn") or tpl_defaults.get("mme.apn") or "internet").strip()
            gw_main = (s.get("spgw.sgi_if_addr") or tpl_defaults.get("spgw.sgi_if_addr") or "10.45.0.1").strip()
            dev_main = (s.get("spgw.sgi_if_name") or tpl_defaults.get("spgw.sgi_if_name") or "ogstun").strip()
            cap_main = int(s.get("spgw.ue_ip_pool_size") or tpl_defaults.get("spgw.ue_ip_pool_size") or 65533)
            net_main = _reconstruct_subnet(gw_main, cap_main)
            entries = [{"subnet": str(net_main), "gateway": gw_main, "dnn": apn_main, "dev": dev_main}]

            v6_raw = (s.get("spgw.sgi_ipv6_prefix") if "spgw.sgi_ipv6_prefix" in s
                      else tpl_defaults.get("spgw.sgi_ipv6_prefix", "")).strip()
            if v6_raw:
                v6_net = ipaddress.IPv6Network(v6_raw if "/" in v6_raw else v6_raw + "/64", strict=False)
                orig_p6 = orig_v6_by_dnn.get(apn_main)
                if orig_p6:
                    try:
                        op6_net = ipaddress.IPv6Network(orig_p6["subnet"], strict=False)
                        if op6_net.network_address == v6_net.network_address:
                            v6_net = op6_net
                    except ValueError:
                        pass
                entries.append({
                    "subnet": str(v6_net),
                    "gateway": str(v6_net.network_address + 1),
                    "dnn": apn_main,
                    "dev": dev_main,
                })

            raw_profs = (s["spgw.apn_profiles"] if "spgw.apn_profiles" in s
                         else tpl_defaults.get("spgw.apn_profiles", ""))
            parsed_profs = _parse_apn_profiles(raw_profs)
            iso_names = list(_isolated_apns(lines))
            for prof in parsed_profs:
                dn = prof["dnn"]
                if dn == apn_main:
                    continue
                dev_dn = orig_dev.get(dn) or ("ogstun_ims" if dn == "ims" else
                                              "ogstun_iot" if dn.startswith("iot") else dev_main)
                gw4 = str(ipaddress.IPv4Address(int(prof["net"].network_address) + 1))
                entries.append({"subnet": str(prof["net"]), "gateway": gw4, "dnn": dn, "dev": dev_dn})
                v6n = prof["v6_net"]
                orig_p6 = orig_v6_by_dnn.get(dn)
                if v6n is None and orig_p6:
                    try:
                        v6n = ipaddress.IPv6Network(orig_p6["subnet"], strict=False)
                    except ValueError:
                        v6n = None
                elif v6n is not None and orig_p6:
                    try:
                        op6_net = ipaddress.IPv6Network(orig_p6["subnet"], strict=False)
                        if op6_net.network_address == v6n.network_address:
                            v6n = op6_net
                    except ValueError:
                        pass
                if v6n is not None:
                    entries.append({
                        "subnet": str(v6n),
                        "gateway": str(v6n.network_address + 1),
                        "dnn": dn,
                        "dev": dev_dn,
                    })
                if prof["isolate"] and dn not in iso_names:
                    iso_names.append(dn)
                elif not prof["isolate"] and dn in iso_names:
                    iso_names.remove(dn)

            smf_sess = ["  session:\n"]
            upf_sess = ["  session:\n"]
            for ent in entries:
                smf_sess.extend([
                    "    - subnet: %s\n" % ent["subnet"],
                    "      gateway: %s\n" % ent["gateway"],
                    "      dnn: %s\n" % ent["dnn"],
                ])
                upf_sess.extend([
                    "    - subnet: %s\n" % ent["subnet"],
                    "      gateway: %s\n" % ent["gateway"],
                    "      dnn: %s\n" % ent["dnn"],
                    "      dev: %s\n" % ent["dev"],
                ])
            _replace_nf_subblock(lines, "smf", "session", smf_sess)
            _replace_nf_subblock(lines, "upf", "session", upf_sess)
            _replace_upf_isolated_apns(lines, iso_names)
        except ValueError as exc:
            notes.append("invalid session pool configuration: %s" % exc)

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
