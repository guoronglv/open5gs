"""Local EPC console. Python 3.6+, no third-party dependencies."""
import argparse
import configparser
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlparse

from secretbox import load_or_create_key, unwrap_hex_secret, wrap_hex_secret

try:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
except ImportError:
    import socketserver
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
        daemon_threads = True


class ConsoleHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, bind, port, handler):
        host = bind[1:-1] if bind.startswith('[') and bind.endswith(']') else bind
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError('监听地址无效')
        self.address_family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        self.ssl_context = None
        ThreadingHTTPServer.__init__(self, (host, port), handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        ThreadingHTTPServer.server_bind(self)

    def enable_tls(self, context):
        self.ssl_context = context

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(15.0)
            if self.ssl_context is not None:
                request.settimeout(20.0)
                first = request.recv(1, socket.MSG_PEEK)
                if not first:
                    return
                if first[0] != 0x16:
                    if client_ip_allowed(client_address[0]):
                        self.redirect_to_https(request)
                    return
                request = self.ssl_context.wrap_socket(request, server_side=True)
                request.settimeout(15.0)
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        if isinstance(err, (ssl.SSLError, socket.timeout, TimeoutError,
                            ConnectionError, BrokenPipeError)):
            return
        ThreadingHTTPServer.handle_error(self, request, client_address)

    def redirect_to_https(self, sock):
        try:
            data = sock.recv(4096).decode('iso-8859-1', 'replace')
            host, path = '', '/'
            for line in data.split('\r\n'):
                if line.lower().startswith('host:'):
                    host = line.split(':', 1)[1].strip()
                elif line.startswith(('GET ', 'POST ', 'HEAD ')):
                    parts = line.split()
                    if len(parts) >= 2:
                        path = parts[1]
            if not host or not host_allowed(host):
                return
            if any(ord(c) < 33 or ord(c) > 126 for c in host):
                return
            if not path.startswith('/') or path.startswith('//') or any(ord(c) < 33 or ord(c) > 126 for c in path):
                path = '/'
            body = b'HTTPS required'
            header = (
                'HTTP/1.1 301 Moved Permanently\r\n'
                'Location: https://{0}{1}\r\n'
                'Content-Length: {2}\r\n'
                'Connection: close\r\n'
                '\r\n'
            ).format(host, path, len(body))
            sock.sendall(header.encode('ascii') + body)
        except (OSError, UnicodeError):
            pass


@contextlib.contextmanager
def _fallback_nullcontext():
    yield


nullcontext = getattr(contextlib, 'nullcontext', _fallback_nullcontext)

ROOT = Path(__file__).resolve().parent
NTN_CONFIG_DIR = ROOT.parent / 'configs' / 'ntn'
LEGACY_CONFIG_DIR = ROOT.parent / 'config'
BASE_FIELDS = 'name auth imsi key op_type op amf sqn qci ip'.split()
EXT_FIELDS = 'allowed_apns allowed_tacs ambr enabled'.split()
FIELDS = BASE_FIELDS + EXT_FIELDS
DEFAULT_EXT = ['*', '*', '0:0', '1']
SECRET = {'key', 'op', 'sqn'}
IPv4 = ipaddress.IPv4Address
TLS_ENABLED = False


def ntn_side_file(name):
    """Locate a sidecar file under configs/ntn, then the old config/ directory."""
    for folder in (NTN_CONFIG_DIR, LEGACY_CONFIG_DIR):
        path = folder / name
        if path.is_file():
            return path
    return NTN_CONFIG_DIR / name


DEFAULT_PASSWORD = 'admin'


SCHEMA_SQL = '''
CREATE TABLE IF NOT EXISTS subscribers (
  imsi TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  auth TEXT NOT NULL,
  key_hex TEXT NOT NULL,
  op_type TEXT NOT NULL,
  op_hex TEXT NOT NULL,
  amf TEXT NOT NULL,
  sqn TEXT NOT NULL,
  qci INTEGER NOT NULL,
  ip_alloc TEXT NOT NULL,
  allowed_apns TEXT NOT NULL DEFAULT '*',
  allowed_tacs TEXT NOT NULL DEFAULT '*',
  ambr TEXT NOT NULL DEFAULT '0:0',
  enabled INTEGER NOT NULL DEFAULT 1,
  msisdn TEXT NOT NULL DEFAULT '',
  slice_sst INTEGER NOT NULL DEFAULT 1,
  slice_sd TEXT NOT NULL DEFAULT '',
  imeisv TEXT NOT NULL DEFAULT '',
  mme_host TEXT NOT NULL DEFAULT '',
  mme_realm TEXT NOT NULL DEFAULT '',
  purge_flag INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS eir (
  pei TEXT NOT NULL,
  supi TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  PRIMARY KEY (pei, supi)
);
CREATE TABLE IF NOT EXISTS sms_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_imsi TEXT NOT NULL,
  to_imsi TEXT NOT NULL,
  dest TEXT NOT NULL,
  body TEXT NOT NULL,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS web_users (
  name TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  salt TEXT NOT NULL,
  hash TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS enbs (
  enb_id INTEGER PRIMARY KEY,
  name TEXT,
  assoc_id INTEGER,
  tac INTEGER,
  tacs TEXT,
  online INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS ue_status (
  imsi TEXT PRIMARY KEY,
  ipv4 TEXT,
  state TEXT,
  enb_id TEXT,
  apn TEXT,
  tac INTEGER,
  mode TEXT,
  online INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS core_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS subscriber_slices (
  imsi TEXT NOT NULL,
  sst INTEGER NOT NULL,
  sd TEXT NOT NULL DEFAULT '',
  is_default INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (imsi, sst, sd)
);
CREATE TABLE IF NOT EXISTS subscriber_sessions (
  imsi TEXT NOT NULL,
  sst INTEGER NOT NULL,
  sd TEXT NOT NULL DEFAULT '',
  dnn TEXT NOT NULL,
  qci INTEGER NOT NULL DEFAULT 9,
  arp_priority INTEGER NOT NULL DEFAULT 8,
  arp_preempt_cap INTEGER NOT NULL DEFAULT 1,
  arp_preempt_vuln INTEGER NOT NULL DEFAULT 1,
  ambr_ul_kbps INTEGER NOT NULL DEFAULT 0,
  ambr_dl_kbps INTEGER NOT NULL DEFAULT 0,
  session_type INTEGER NOT NULL DEFAULT 3,
  ip_alloc TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (imsi, sst, sd, dnn)
);
CREATE TABLE IF NOT EXISTS subscriber_pcc_rules (
  imsi TEXT NOT NULL,
  sst INTEGER NOT NULL,
  sd TEXT NOT NULL DEFAULT '',
  dnn TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  qci INTEGER NOT NULL DEFAULT 9,
  precedence INTEGER NOT NULL DEFAULT 255,
  flow TEXT NOT NULL DEFAULT '',
  flow_direction INTEGER NOT NULL DEFAULT 3,
  mbr_ul_kbps INTEGER NOT NULL DEFAULT 0,
  mbr_dl_kbps INTEGER NOT NULL DEFAULT 0,
  gbr_ul_kbps INTEGER NOT NULL DEFAULT 0,
  gbr_dl_kbps INTEGER NOT NULL DEFAULT 0,
  arp_priority INTEGER NOT NULL DEFAULT 8,
  arp_preempt_cap INTEGER NOT NULL DEFAULT 1,
  arp_preempt_vuln INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (imsi, sst, sd, dnn, rule_id)
);
CREATE TABLE IF NOT EXISTS subscriber_ifc (
  imsi TEXT NOT NULL,
  priority INTEGER NOT NULL,
  server_name TEXT NOT NULL,
  default_handling INTEGER NOT NULL DEFAULT 0,
  method TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (imsi, priority)
);
'''


def _chmod_private(path):
    try:
        os.chmod(str(path), 0o600)
        for suffix in ('-wal', '-shm'):
            extra = Path(str(path) + suffix)
            if extra.exists():
                os.chmod(str(extra), 0o600)
    except OSError:
        pass


def db_file_of(conn):
    for row in conn.execute('PRAGMA database_list'):
        if row[1] == 'main' and row[2]:
            return Path(row[2])
    raise ValueError('无法定位数据库文件')


def migrate_subscriber_secrets(conn, db_path):
    master = load_or_create_key(db_path)
    changed = False
    for item in conn.execute('SELECT imsi, key_hex, op_hex FROM subscribers'):
        key_plain, key_legacy = unwrap_hex_secret(master, item['key_hex'])
        op_plain, op_legacy = unwrap_hex_secret(master, item['op_hex'])
        if not re.fullmatch('[a-fA-F0-9]{32}', key_plain) or not re.fullmatch('[a-fA-F0-9]{32}', op_plain):
            raise ValueError('HSS 鉴权字段格式错误')
        if key_legacy or op_legacy:
            conn.execute('UPDATE subscribers SET key_hex=?, op_hex=? WHERE imsi=?',
                         (wrap_hex_secret(master, key_plain), wrap_hex_secret(master, op_plain), item['imsi']))
            changed = True
    if changed:
        conn.commit()
    return master


def _table_columns(conn, table):
    return {r[1] for r in conn.execute('PRAGMA table_info(%s)' % table)}


def migrate_legacy_eir(conn):
    cols = _table_columns(conn, 'eir')
    if 'imei' not in cols or 'pei' in cols:
        return
    conn.execute(
        'CREATE TABLE IF NOT EXISTS eir_ntn ('
        'pei TEXT NOT NULL, supi TEXT NOT NULL DEFAULT \'\', status TEXT NOT NULL, '
        'PRIMARY KEY (pei, supi))')
    status_map = {1: 'WHITELISTED', 2: 'BLACKLISTED', 3: 'GREYLISTED'}
    for row in conn.execute('SELECT imei, imsi, status FROM eir'):
        status = row[2]
        if isinstance(status, int) or (isinstance(status, str) and status.isdigit()):
            status = status_map.get(int(status), str(status))
        conn.execute(
            'INSERT OR IGNORE INTO eir_ntn(pei,supi,status) VALUES(?,?,?)',
            (row[0], row[1] or '', status or 'WHITELISTED'))
    conn.execute('DROP TABLE eir')
    conn.execute('ALTER TABLE eir_ntn RENAME TO eir')


def migrate_legacy_sms_queue(conn):
    cols = _table_columns(conn, 'sms_queue')
    if 'text' not in cols or 'body' in cols:
        return
    conn.execute(
        'CREATE TABLE IF NOT EXISTS sms_queue_ntn ('
        'id INTEGER PRIMARY KEY AUTOINCREMENT,'
        'from_imsi TEXT NOT NULL, to_imsi TEXT NOT NULL, dest TEXT NOT NULL,'
        'body TEXT NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL)')
    conn.execute(
        'INSERT INTO sms_queue_ntn(id,from_imsi,to_imsi,dest,body,state,created_at) '
        'SELECT id,from_imsi,to_imsi,dest,text,state,ts FROM sms_queue')
    conn.execute('DROP TABLE sms_queue')
    conn.execute('ALTER TABLE sms_queue_ntn RENAME TO sms_queue')


def open_epc_db(path, migrate=True):
    path = Path(path)
    if path.exists() and path.is_symlink():
        raise ValueError('数据库须为普通文件')
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path.parent), 0o700)
    except OSError:
        pass
    conn = sqlite3.connect(str(path), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    if migrate:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.executescript(SCHEMA_SQL)
        cols = {r[1] for r in conn.execute('PRAGMA table_info(subscribers)')}
        if 'msisdn' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN msisdn TEXT NOT NULL DEFAULT ''")
        if 'slice_sst' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN slice_sst INTEGER NOT NULL DEFAULT 1")
        if 'slice_sd' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN slice_sd TEXT NOT NULL DEFAULT ''")
        if 'imeisv' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN imeisv TEXT NOT NULL DEFAULT ''")
        if 'mme_host' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN mme_host TEXT NOT NULL DEFAULT ''")
        if 'mme_realm' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN mme_realm TEXT NOT NULL DEFAULT ''")
        if 'purge_flag' not in cols:
            conn.execute("ALTER TABLE subscribers ADD COLUMN purge_flag INTEGER NOT NULL DEFAULT 0")
        pcc_cols = _table_columns(conn, 'subscriber_pcc_rules')
        if 'arp_priority' not in pcc_cols:
            conn.execute("ALTER TABLE subscriber_pcc_rules ADD COLUMN arp_priority INTEGER NOT NULL DEFAULT 8")
        if 'arp_preempt_cap' not in pcc_cols:
            conn.execute("ALTER TABLE subscriber_pcc_rules ADD COLUMN arp_preempt_cap INTEGER NOT NULL DEFAULT 1")
        if 'arp_preempt_vuln' not in pcc_cols:
            conn.execute("ALTER TABLE subscriber_pcc_rules ADD COLUMN arp_preempt_vuln INTEGER NOT NULL DEFAULT 1")
        migrate_legacy_eir(conn)
        migrate_legacy_sms_queue(conn)
        conn.commit()
        migrate_subscriber_secrets(conn, path)
        _chmod_private(path)
    return conn


def import_subscribers_csv(conn, csv_path, fallback=None):
    count = conn.execute('SELECT COUNT(*) FROM subscribers').fetchone()[0]
    if count:
        return 0
    csv_path = Path(csv_path) if csv_path else None
    if csv_path is None or not csv_path.is_file() or csv_path.is_symlink():
        csv_path = Path(fallback) if fallback else None
    if csv_path is None or not csv_path.is_file() or csv_path.is_symlink():
        return 0
    master = load_or_create_key(db_file_of(conn))
    added = 0
    for line in csv_path.read_text(encoding='utf-8').splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        row = [part.strip() for part in line.split(',')]
        if len(row) not in (10, 14):
            raise ValueError('旧签约 CSV 格式错误，无法导入数据库')
        ext = row[10:] if len(row) == 14 else list(DEFAULT_EXT)
        conn.execute(
            'INSERT OR REPLACE INTO subscribers('
            'imsi,name,auth,key_hex,op_type,op_hex,amf,sqn,qci,ip_alloc,'
            'allowed_apns,allowed_tacs,ambr,enabled) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (row[2], row[0], row[1], wrap_hex_secret(master, row[3]), row[4], wrap_hex_secret(master, row[5]),
             row[6], row[7], int(row[8]), row[9],
             ext[0], ext[1], ext[2], 0 if ext[3] == '0' else 1))
        added += 1
    conn.commit()
    return added


def _unlink_quiet(path_obj):
    try:
        path_obj.unlink()
    except FileNotFoundError:
        pass


def subnet(gateway, capacity):
    for prefix in range(24, 7, -1):
        net = ipaddress.ip_network('{}/{}'.format(gateway, prefix), strict=False)
        if net.network_address < gateway and int(gateway) + capacity < int(net.broadcast_address):
            return net
    raise ValueError('SGi 地址池配置无效')


# 网管可改的核心网参数。键名是页面字段，值是 core_settings 的 section 与 key。
CORE_FIELDS = (
    ('mme_name', 'mme', 'name', 'text'),
    ('mcc', 'mme', 'mcc', 'mcc'),
    ('mnc', 'mme', 'mnc', 'mnc'),
    ('mme_code', 'mme', 'mme_code', 'hex8'),
    ('mme_group', 'mme', 'mme_group', 'hex16'),
    ('tac', 'mme', 'tac', 'hex16'),
    ('tac_list', 'mme', 'tac_list', 'tac_list'),
    ('mme_bind_addr', 'mme', 'mme_bind_addr', 'ip'),
    ('apn', 'mme', 'apn', 'apn'),
    ('dns_addr', 'mme', 'dns_addr', 'ipv4'),
    ('dns_ipv6_addr', 'mme', 'dns_ipv6_addr', 'ipv6'),
    ('encryption_algo', 'mme', 'encryption_algo', 'enc'),
    ('integrity_algo', 'mme', 'integrity_algo', 'int'),
    ('allow_null_cipher', 'mme', 'allow_null_cipher', 'bool'),
    ('strict_tac_check', 'mme', 'strict_tac_check', 'bool'),
    ('smart_paging', 'mme', 'smart_paging', 'bool'),
    ('gtpu_bind_addr', 'spgw', 'gtpu_bind_addr', 'ip'),
    ('sgi_if_addr', 'spgw', 'sgi_if_addr', 'ipv4'),
    ('sgi_if_name', 'spgw', 'sgi_if_name', 'ifname'),
    ('sgi_ipv6_prefix', 'spgw', 'sgi_ipv6_prefix', 'ipv6'),
    ('ue_ip_pool_size', 'spgw', 'ue_ip_pool_size', 'pool'),
    ('apn_profiles', 'spgw', 'apn_profiles', 'profiles'),
    ('inter_apn_isolation', 'spgw', 'inter_apn_isolation', 'bool'),
    ('default_ue_isolation', 'spgw', 'default_ue_isolation', 'bool'),
    ('strict_apn_match', 'spgw', 'strict_apn_match', 'bool'),
    ('metrics_bind_addr', 'metrics', 'bind_addr', 'ipv4'),
    ('metrics_port', 'metrics', 'port', 'port'),
    ('paging_timer', 'mme', 'paging_timer', 'uint'),
    ('ntn_enabled', 'mme', 'ntn_enabled', 'bool'),
    ('ntn_orbit', 'mme', 'ntn_orbit', 'orbit'),
    ('ntn_rtt_margin_s', 'mme', 'ntn_rtt_margin_s', 'uint'),
    ('psm_enable', 'mme', 'psm_enable', 'bool'),
    ('psm_max_t3324_s', 'mme', 'psm_max_t3324_s', 'uint'),
    ('psm_max_t3412_ext_s', 'mme', 'psm_max_t3412_ext_s', 'uint'),
    ('psm_min_t3412_ext_s', 'mme', 'psm_min_t3412_ext_s', 'uint'),
    ('edrx_enable', 'mme', 'edrx_enable', 'bool'),
    ('edrx_max_cycle_idx', 'mme', 'edrx_max_cycle_idx', 'uint'),
    ('edrx_max_ptw_idx', 'mme', 'edrx_max_ptw_idx', 'uint'),
    ('scef_enable', 'mme', 'scef_enable', 'bool'),
    ('scef_transport', 'mme', 'scef_transport', 'transport'),
    ('scef_origin_host', 'mme', 'scef_origin_host', 'host'),
    ('scef_origin_realm', 'mme', 'scef_origin_realm', 'host'),
    ('scef_bind_addr', 'mme', 'scef_bind_addr', 'ip'),
    ('scef_bind_port', 'mme', 'scef_bind_port', 'port'),
    ('scef_peer_addr', 'mme', 'scef_peer_addr', 'ip'),
    ('scef_peer_port', 'mme', 'scef_peer_port', 'port'),
    ('splmn_rate_ctrl_ul', 'mme', 'splmn_rate_ctrl_ul', 'uint'),
    ('apn_rate_ctrl_pkts', 'mme', 'apn_rate_ctrl_pkts', 'uint'),
    ('apn_rate_ctrl_window_s', 'mme', 'apn_rate_ctrl_window_s', 'uint'),
    ('rohc_enable', 'mme', 'rohc_enable', 'bool'),
    ('rohc_max_cid', 'mme', 'rohc_max_cid', 'uint'),
    ('non_ip_mtu', 'mme', 'non_ip_mtu', 'uint'),
    ('cp_to_up_bytes', 'mme', 'cp_to_up_bytes', 'uint'),
    ('up_to_cp_pkts', 'mme', 'up_to_cp_pkts', 'uint'),
    # --- shared / 4G NTN additions ---
    ('ntn_altitude_km', 'mme', 'ntn_altitude_km', 'uint'),
    ('ntn_regenerative', 'mme', 'ntn_regenerative', 'bool'),
    ('leo_enb_ttl_s', 'mme', 'leo_enb_ttl_s', 'uint'),
    # --- 5G AMF / NR-NTN ---
    ('amf_name', 'amf', 'amf_name', 'text'),
    ('amf_region', 'amf', 'region', 'uint'),
    ('amf_set', 'amf', 'set', 'uint'),
    ('amf_tac_list', 'amf', 'tac_list', 'tac_list'),
    ('amf_slice_sst', 'amf', 'slice_sst', 'uint'),
    ('nia_algo', 'amf', 'nia_algo', 'nia'),
    ('nea_algo', 'amf', 'nea_algo', 'nea'),
    ('amf_allow_null_cipher', 'amf', 'allow_null_cipher', 'bool'),
    ('amf_ntn_enabled', 'amf', 'ntn_enabled', 'bool'),
    ('amf_ntn_orbit', 'amf', 'ntn_orbit', 'orbit'),
    ('amf_ntn_altitude_km', 'amf', 'ntn_altitude_km', 'uint'),
    ('amf_ntn_rtt_margin_s', 'amf', 'ntn_rtt_margin_s', 'uint'),
    ('amf_nas_sms_enable', 'amf', 'nas_sms_enable', 'bool'),
    ('amf_nas_sms_port', 'amf', 'nas_sms_port', 'port'),
    # --- IMS (Kamailio Lite IMS + RTPEngine) ---
    ('ims_domain', 'ims', 'domain', 'domain'),
    ('ims_pcscf_ip', 'ims', 'pcscf_ip', 'ipv4'),
    ('ims_sip_port', 'ims', 'sip_port', 'port'),
    ('ims_local_call', 'ims', 'local_call', 'bool'),
    ('ims_sms_bridge', 'ims', 'sms_bridge', 'bool'),
    ('ims_rx_enable', 'ims', 'rx_enable', 'bool'),
    ('ims_rtpengine_port', 'ims', 'rtpengine_port', 'port'),
    ('ims_sip_fr_timer_ms', 'ims', 'sip_fr_timer_ms', 'uint'),
    ('ims_sip_fr_inv_timer_ms', 'ims', 'sip_fr_inv_timer_ms', 'uint'),
    ('ims_reg_expires', 'ims', 'reg_expires', 'uint'),
    ('ims_mme_sms_port', 'ims', 'mme_sms_port', 'port'),
)
CORE_DEFAULTS = {
    'mme_name': 'srsmme01',
    'mcc': '901',
    'mnc': '70',
    'mme_code': '0x1a',
    'mme_group': '0x0001',
    'tac': '0x0007',
    'tac_list': '',
    'mme_bind_addr': '127.0.1.100',
    'apn': 'srsapn',
    'dns_addr': '8.8.8.8',
    'dns_ipv6_addr': '2001:4860:4860::8888',
    'encryption_algo': 'EEA2',
    'integrity_algo': 'EIA2',
    'allow_null_cipher': 'false',
    'strict_tac_check': 'false',
    'smart_paging': 'true',
    'gtpu_bind_addr': '127.0.1.100',
    'sgi_if_addr': '172.16.0.1',
    'sgi_if_name': 'srs_spgw_sgi',
    'sgi_ipv6_prefix': 'fd00:7372:7365:7063::',
    'ue_ip_pool_size': '32768',
    'apn_profiles': '',
    'inter_apn_isolation': 'true',
    'default_ue_isolation': 'false',
    'strict_apn_match': 'false',
    'metrics_bind_addr': '127.0.0.1',
    'metrics_port': '9091',
    'paging_timer': '2',
    'ntn_enabled': 'false',
    'ntn_orbit': 'none',
    'ntn_rtt_margin_s': '0',
    'psm_enable': 'false',
    'psm_max_t3324_s': '60',
    'psm_max_t3412_ext_s': '86400',
    'psm_min_t3412_ext_s': '600',
    'edrx_enable': 'false',
    'edrx_max_cycle_idx': '13',
    'edrx_max_ptw_idx': '15',
    'scef_enable': 'true',
    'scef_transport': 'udp',
    'scef_origin_host': 'mme.epc.local',
    'scef_origin_realm': 'epc.local',
    'scef_bind_addr': '127.0.0.1',
    'scef_bind_port': '38680',
    'scef_peer_addr': '127.0.0.1',
    'scef_peer_port': '38681',
    'splmn_rate_ctrl_ul': '0',
    'apn_rate_ctrl_pkts': '0',
    'apn_rate_ctrl_window_s': '60',
    'rohc_enable': 'true',
    'rohc_max_cid': '15',
    'non_ip_mtu': '1358',
    'cp_to_up_bytes': '0',
    'up_to_cp_pkts': '0',
    'ntn_altitude_km': '1000',
    'ntn_regenerative': 'true',
    'leo_enb_ttl_s': '180',
    'amf_name': 'tienchu-leo-sat01-amf',
    'amf_region': '2',
    'amf_set': '1',
    'amf_tac_list': '7;301;302;303',
    'amf_slice_sst': '1',
    'nia_algo': 'NIA2',
    'nea_algo': 'NEA2',
    'amf_allow_null_cipher': 'true',
    'amf_ntn_enabled': 'true',
    'amf_ntn_orbit': 'leo',
    'amf_ntn_altitude_km': '1000',
    'amf_ntn_rtt_margin_s': '3',
    'amf_nas_sms_enable': 'true',
    'amf_nas_sms_port': '5091',
    'ims_domain': '',
    'ims_pcscf_ip': '10.46.0.1',
    'ims_sip_port': '5060',
    'ims_local_call': 'true',
    'ims_sms_bridge': 'true',
    'ims_rx_enable': 'false',
    'ims_rtpengine_port': '2223',
    'ims_sip_fr_timer_ms': '5000',
    'ims_sip_fr_inv_timer_ms': '45000',
    'ims_reg_expires': '3600',
    'ims_mme_sms_port': '5090',
}

_TEMPLATE_CACHE = {}


def template_defaults():
    """Values of the running profile (configs/ntn/*.yaml) in console-field form.

    The YAML template is the single source of truth when NTN_TEMPLATE is set, so
    the console shows what is really running until an operator saves a change.
    """
    tpl_env = os.environ.get('NTN_TEMPLATE', '').strip()
    if not tpl_env:
        return {}
    root = Path(os.environ.get('NTN_ROOT') or ROOT.parent)
    tpl = Path(tpl_env)
    try:
        stamp = tpl.stat().st_mtime
    except OSError:
        return {}
    cached = _TEMPLATE_CACHE.get(str(tpl))
    if cached and cached[0] == stamp:
        return dict(cached[1])
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location('render_config', str(root / 'scripts' / 'render_config.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        raw = mod.dump_defaults(tpl.read_text(encoding='utf-8'))
    except Exception:
        return {}
    slot_to_field = {setting_key(s, k): f for f, s, k, _t in CORE_FIELDS}
    slot_to_field['mme.mme_name'] = 'mme_name'
    out = {slot_to_field[k]: v for k, v in raw.items() if k in slot_to_field}
    _TEMPLATE_CACHE[str(tpl)] = (stamp, out)
    return dict(out)


def setting_key(section, key):
    return '{}.{}'.format(section, key)


def parse_ini_settings(path):
    values = {}
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        return values
    cfg = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=('#',))
    cfg.read(str(path), encoding='utf-8')
    for section in cfg.sections():
        for key, value in cfg.items(section):
            values[setting_key(section, key)] = value.strip()
    return values


def default_core_settings():
    # Console fields are NOT seeded: their values come from the YAML template
    # until the operator saves, so the console never shadows the running profile.
    values = {}
    values.update({
        'hss.db_file': 'data/epc.db',
        'mme.worker_threads': '4',
        'mme.max_enbs': '1024',
        'mme.max_ues': '32768',
        'spgw.worker_threads': '4',
        'spgw.max_paging_queue': '100',
        'spgw.dl_buffer_hold_s': '3600',
        'epc.state_save_interval_s': '30',
        'log.all_level': 'info',
        'log.all_hex_limit': '32',
        'log.filename': '/tmp/epc.log',
        'pcap.enable': 'false',
        'pcap.filename': '/tmp/epc.pcap',
    })
    return values


def seed_core_settings(conn, db_path):
    count = conn.execute('SELECT COUNT(*) FROM core_settings').fetchone()[0]
    if count:
        return False
    values = {}
    for candidate in (ntn_side_file('epc.conf'),):
        values = parse_ini_settings(candidate)
        if values:
            break
    core_slots = {setting_key(s, k) for _f, s, k, _t in CORE_FIELDS}
    values = {k: v for k, v in values.items() if k not in core_slots}
    if not values:
        values = default_core_settings()
    values['hss.db_file'] = str(db_path)
    values['metrics.bind_addr'] = '127.0.0.1'
    if not values.get('metrics.port') or values.get('metrics.port') == '0':
        values['metrics.port'] = '9091'
    conn.executemany('INSERT OR REPLACE INTO core_settings(key, value) VALUES(?, ?)',
                     [(key, values[key]) for key in sorted(values)])
    conn.commit()
    return True


def init_runtime_db(path):
    path = Path(path)
    conn = open_epc_db(path)
    try:
        seeded = seed_core_settings(conn, path)
        if not seeded:
            bind_row = conn.execute("SELECT value FROM core_settings WHERE key='metrics.bind_addr'").fetchone()
            if bind_row is None or not str(bind_row[0]).strip():
                conn.execute("INSERT OR REPLACE INTO core_settings(key, value) VALUES('metrics.bind_addr', '127.0.0.1')")
            port_row = conn.execute("SELECT value FROM core_settings WHERE key='metrics.port'").fetchone()
            if port_row is None or not str(port_row[0]).strip():
                conn.execute("INSERT OR REPLACE INTO core_settings(key, value) VALUES('metrics.port', '9091')")
            conn.commit()
    finally:
        conn.close()
    return path


def read_core_settings_map(path):
    conn = open_epc_db(path)
    try:
        seed_core_settings(conn, path)
        return {row['key']: row['value'] for row in conn.execute('SELECT key, value FROM core_settings')}
    finally:
        conn.close()


def normalize_core_values(values):
    for field, _section, _key, kind in CORE_FIELDS:
        if kind == 'bool':
            values[field] = 'true' if str(values[field]).lower() in ('1', 'true', 'yes', 'on') else 'false'
        elif kind in ('enc', 'int', 'nia', 'nea'):
            values[field] = str(values[field]).upper()
    return values


def read_core_config(path):
    values = dict(CORE_DEFAULTS)
    tpl_vals = template_defaults()
    values.update(tpl_vals)
    if path is None:
        return normalize_core_values(values)
    stored = read_core_settings_map(path)
    ntn_saved = stored.get('ntn.saved') == '1'
    for field, section, key, _kind in CORE_FIELDS:
        if tpl_vals and not ntn_saved and section != 'metrics':
            continue
        slot = setting_key(section, key)
        if slot in stored:
            values[field] = stored[slot]
    return normalize_core_values(values)


def write_core_config(path, values):
    conn = open_epc_db(path)
    try:
        seed_core_settings(conn, path)
        rows = [(setting_key(section, key), values[field]) for field, section, key, _kind in CORE_FIELDS]
        rows.append(('ntn.saved', '1'))   # tells render_config.py that these values are authoritative
        conn.executemany('INSERT OR REPLACE INTO core_settings(key, value) VALUES(?, ?)', rows)
        conn.commit()
    finally:
        conn.close()


def _parse_tac_token(token):
    text = token.strip()
    if not text:
        raise ValueError('TAC 列表含空项')
    value = int(text, 0)
    if not 0 <= value <= 0xFFFF:
        raise ValueError('TAC 超出 16 位范围')
    return value


def validate_core_config(data):
    if set(data) != {field for field, _s, _k, _t in CORE_FIELDS}:
        raise ValueError('配置字段不完整')
    values = {key: data[key].strip() for key in data}
    if not re.fullmatch(r'[0-9]{3}', values['mcc']):
        raise ValueError('MCC 须为 3 位数字')
    if not re.fullmatch(r'[0-9]{2,3}', values['mnc']):
        raise ValueError('MNC 须为 2 或 3 位数字')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,32}', values['mme_name']):
        raise ValueError('MME 名称无效')
    for field, limit, fmt, label in (
            ('mme_code', 0xFF, '0x{:02x}', 'MME Code'),
            ('mme_group', 0xFFFF, '0x{:04x}', 'MME Group'),
            ('tac', 0xFFFF, '0x{:04x}', 'TAC')):
        try:
            number = int(values[field], 0)
        except ValueError:
            raise ValueError(label + ' 须为十进制或 0x 十六进制')
        if not 0 <= number <= limit:
            raise ValueError(label + ' 超出范围')
        values[field] = fmt.format(number)
    if values['tac_list']:
        for token in re.split(r'[,;]', values['tac_list']):
            if token.strip():
                _parse_tac_token(token)
    for field, label in (('mme_bind_addr', 'S1-MME 地址'), ('gtpu_bind_addr', 'S1-U 地址')):
        try:
            ipaddress.ip_address(values[field])
        except ValueError:
            raise ValueError(label + ' 不是有效 IPv4 或 IPv6')
    for field, label in (('dns_addr', 'DNS 地址'), ('sgi_if_addr', 'SGi 地址'),
                         ('metrics_bind_addr', '管理接口地址')):
        try:
            ipaddress.IPv4Address(values[field])
        except ValueError:
            raise ValueError(label + ' 不是有效 IPv4')
    if not ipaddress.IPv4Address(values['metrics_bind_addr']).is_loopback:
        raise ValueError('管理接口地址须为本机回环地址')
    try:
        ipaddress.IPv6Address(values['dns_ipv6_addr'])
        v6_raw = values['sgi_ipv6_prefix']
        if '/' in v6_raw:
            v6_net = ipaddress.IPv6Network(v6_raw, strict=False)
            if v6_net.prefixlen != 64:
                raise ValueError('SGi IPv6 前缀长度须为 /64')
            values['sgi_ipv6_prefix'] = str(v6_net.network_address)
        else:
            v6_net = ipaddress.IPv6Network(v6_raw + '/64', strict=False)
            values['sgi_ipv6_prefix'] = str(v6_net.network_address)
    except ValueError:
        raise ValueError('IPv6 地址或前缀无效')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', values['apn']):
        raise ValueError('默认 APN 无效')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,15}', values['sgi_if_name']):
        raise ValueError('SGi 接口名无效')
    if values['encryption_algo'] not in ('EEA0', 'EEA1', 'EEA2', 'EEA3'):
        raise ValueError('加密算法须为 EEA0 至 EEA3')
    if values['integrity_algo'] not in ('EIA1', 'EIA2', 'EIA3'):
        raise ValueError('完整性算法须为 EIA1、EIA2 或 EIA3')
    for field in ('allow_null_cipher', 'strict_tac_check', 'smart_paging',
                  'inter_apn_isolation', 'default_ue_isolation', 'strict_apn_match',
                  'ntn_enabled', 'psm_enable', 'edrx_enable', 'scef_enable', 'rohc_enable',
                  'ntn_regenerative', 'amf_allow_null_cipher', 'amf_ntn_enabled',
                  'amf_nas_sms_enable', 'ims_local_call', 'ims_sms_bridge', 'ims_rx_enable'):
        if values[field] not in ('true', 'false'):
            raise ValueError('开关字段须为 true 或 false')
    if values['encryption_algo'] == 'EEA0' and values['allow_null_cipher'] != 'true':
        raise ValueError('EEA0 需要同时允许空加密')
    try:
        pool = int(values['ue_ip_pool_size'])
        port = int(values['metrics_port'])
    except ValueError:
        raise ValueError('地址池容量或管理端口不是整数')
    if not 1 <= pool <= 1048574:
        raise ValueError('地址池容量超出范围')
    if not 0 <= port <= 65535:
        raise ValueError('管理端口超出范围')
    default_sgi_net = subnet(IPv4(values['sgi_if_addr']), pool)
    if values['apn_profiles']:
        profiles = parse_apn_profiles_cfg(values['apn_profiles'], strict=True, default_sgi_net=default_sgi_net)
        if not profiles:
            raise ValueError('APN 地址池格式无效')
    if values['ntn_orbit'] not in ('none', 'leo', 'meo', 'geo', 'othersat'):
        raise ValueError('NTN 轨道须为 none、leo、meo、geo 或 othersat')
    if values['scef_transport'] not in ('udp', 'diameter'):
        raise ValueError('SCEF 传输须为 udp 或 diameter')
    for field, label in (('scef_origin_host', 'SCEF Origin-Host'), ('scef_origin_realm', 'SCEF Origin-Realm')):
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', values[field]):
            raise ValueError(label + ' 无效')
    for field, label in (('scef_bind_addr', 'SCEF 本地地址'), ('scef_peer_addr', 'SCEF 对端地址')):
        try:
            ipaddress.IPv4Address(values[field])
        except ValueError:
            raise ValueError(label + ' 不是有效 IPv4')
    if not re.fullmatch(r'[A-Za-z0-9._-]{1,32}', values['amf_name']):
        raise ValueError('AMF 名称无效')
    if values['nia_algo'] not in ('NIA1', 'NIA2', 'NIA3'):
        raise ValueError('5G 完整性算法须为 NIA1、NIA2 或 NIA3')
    if values['nea_algo'] not in ('NEA0', 'NEA1', 'NEA2', 'NEA3'):
        raise ValueError('5G 加密算法须为 NEA0 至 NEA3')
    if values['nea_algo'] == 'NEA0' and values['amf_allow_null_cipher'] != 'true':
        raise ValueError('NEA0 需要同时允许 5G 空加密')
    if values['amf_ntn_orbit'] not in ('none', 'leo', 'meo', 'geo', 'othersat'):
        raise ValueError('5G NTN 轨道须为 none、leo、meo、geo 或 othersat')
    if not any(t.strip() for t in re.split(r'[,;]', values['amf_tac_list'])):
        raise ValueError('5G TAC 列表不能为空')
    for token in re.split(r'[,;]', values['amf_tac_list']):
        if token.strip():
            _parse_tac_token(token)
    if values['ims_domain'] and not re.fullmatch(
            r'[A-Za-z0-9]([A-Za-z0-9.-]{0,126}[A-Za-z0-9])?', values['ims_domain']):
        raise ValueError('IMS 域名无效（留空则按 MCC/MNC 自动生成）')
    try:
        pcscf = ipaddress.IPv4Address(values['ims_pcscf_ip'])
    except ValueError:
        raise ValueError('P-CSCF 地址不是有效 IPv4')
    if pcscf.is_loopback or pcscf.is_unspecified or pcscf.is_multicast:
        raise ValueError('P-CSCF 地址须为终端可达的单播地址')
    ranges = (
        ('ntn_altitude_km', 0, 40000, 'NTN 轨道高度'),
        ('leo_enb_ttl_s', 0, 86400, 'LEO eNB 存活时间'),
        ('amf_region', 0, 255, 'AMF Region ID'),
        ('amf_set', 0, 1023, 'AMF Set ID'),
        ('amf_slice_sst', 1, 255, '切片 SST'),
        ('amf_ntn_altitude_km', 0, 40000, '5G NTN 轨道高度'),
        ('amf_ntn_rtt_margin_s', 0, 3600, '5G NTN RTT 裕量'),
        ('amf_nas_sms_port', 1, 65535, '5G 短信桥端口'),
        ('ims_sip_port', 1, 65535, 'SIP 端口'),
        ('ims_rtpengine_port', 1, 65535, 'RTPEngine 控制端口'),
        ('ims_mme_sms_port', 1, 65535, '4G 短信桥端口'),
        ('ims_sip_fr_timer_ms', 500, 60000, 'SIP 事务超时'),
        ('ims_sip_fr_inv_timer_ms', 5000, 300000, 'SIP INVITE 超时'),
        ('ims_reg_expires', 300, 7200, 'IMS 注册有效期'),
        ('paging_timer', 1, 60, '寻呼定时器'),
        ('ntn_rtt_margin_s', 0, 3600, 'NTN RTT 裕量'),
        ('psm_max_t3324_s', 0, 11160, 'PSM T3324 上限'),
        ('psm_max_t3412_ext_s', 0, 35712000, 'PSM T3412 上限'),
        ('psm_min_t3412_ext_s', 0, 35712000, 'PSM T3412 下限'),
        ('edrx_max_cycle_idx', 2, 15, 'eDRX 周期索引'),
        ('edrx_max_ptw_idx', 0, 15, 'eDRX PTW 索引'),
        ('scef_bind_port', 0, 65535, 'SCEF 本地端口'),
        ('scef_peer_port', 0, 65535, 'SCEF 对端端口'),
        ('splmn_rate_ctrl_ul', 0, 65535, '服务 PLMN 速率控制'),
        ('apn_rate_ctrl_pkts', 0, 16777215, 'APN 速率控制包数'),
        ('apn_rate_ctrl_window_s', 1, 86400, 'APN 速率控制窗口'),
        ('rohc_max_cid', 1, 15, 'RoHC MAX_CID'),
        ('non_ip_mtu', 128, 2000, 'Non-IP MTU'),
        ('cp_to_up_bytes', 0, 1048576, 'CP 转 UP 字节阈值'),
        ('up_to_cp_pkts', 0, 65535, 'UP 转 CP 包数阈值'),
    )
    ints = {}
    for field, low, high, label in ranges:
        try:
            ints[field] = int(values[field], 0)
        except ValueError:
            raise ValueError(label + ' 须为整数')
        if not low <= ints[field] <= high:
            raise ValueError(label + ' 超出范围')
        values[field] = str(ints[field])
    if ints['psm_min_t3412_ext_s'] > ints['psm_max_t3412_ext_s']:
        raise ValueError('PSM T3412 下限不能大于上限')
    sip_ports = [ints['ims_sip_port'], ints['ims_mme_sms_port'],
                 ints['amf_nas_sms_port'], ints['ims_rtpengine_port']]
    if len(set(sip_ports)) != len(sip_ports):
        raise ValueError('SIP、4G/5G 短信桥与 RTPEngine 端口不能重复')
    if values['amf_ntn_enabled'] == 'true' and values['amf_ntn_orbit'] == 'none':
        raise ValueError('启用 5G NTN 时须指定轨道类型')
    if values['ntn_enabled'] == 'true' and values['ntn_orbit'] == 'none':
        raise ValueError('启用 NTN 时须指定轨道类型')
    return values


PASS_MIN = 5
USER_NAME = re.compile(r'^[A-Za-z][A-Za-z0-9_]{2,31}$')
ROLES = ('admin', 'viewer')


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('ascii'), 120000)
    return salt, digest.hex()


def check_password(password, salt, digest):
    _, current = hash_password(password, salt)
    return hmac.compare_digest(current, digest)


def validate_username(name):
    if not USER_NAME.fullmatch(name or ''):
        raise ValueError('账号须以字母开头，长度 3 到 32，仅含字母、数字和下划线')
    return name


def validate_password(password):
    if not isinstance(password, str) or len(password) < PASS_MIN:
        raise ValueError('密码至少 {} 位'.format(PASS_MIN))
    if len(password) > 64:
        raise ValueError('密码过长')
    if password == DEFAULT_PASSWORD:
        raise ValueError('不能继续使用默认密码 admin')
    return password


_DUMMY_SALT, _DUMMY_HASH = hash_password('dummy-timing-guard-password', '00' * 16)


def needs_password_change(row):
    if not row:
        return False
    if 'must_change' not in row:
        row['must_change'] = check_password(DEFAULT_PASSWORD, row['salt'], row['hash'])
    return bool(row['must_change'])


class UserStore:
    def __init__(self, path=None, demo=False):
        self.demo = demo
        self.path = None if demo or path is None else Path(path)
        self.users = {}
        self.load()

    def load(self):
        self.users = {}
        if self.path is not None:
            conn = open_epc_db(self.path)
            try:
                rows = list(conn.execute('SELECT name, role, salt, hash, enabled FROM web_users'))
                if not rows:
                    legacy = ntn_side_file('web_users.json')
                    if legacy.is_file() and not legacy.is_symlink():
                        data = json.loads(legacy.read_text(encoding='utf-8'))
                        for row in data.get('users', []):
                            name = row.get('name', '')
                            role = row.get('role', 'viewer')
                            if USER_NAME.fullmatch(name) and role in ROLES:
                                conn.execute(
                                    'INSERT OR REPLACE INTO web_users(name, role, salt, hash, enabled) VALUES(?,?,?,?,?)',
                                    (name, role, row['salt'], row['hash'], 1 if row.get('enabled', True) else 0))
                        conn.commit()
                        try:
                            os.chmod(str(legacy), 0o600)
                        except OSError:
                            pass
                        rows = list(conn.execute('SELECT name, role, salt, hash, enabled FROM web_users'))
                for row in rows:
                    name, role = row['name'], row['role']
                    if not USER_NAME.fullmatch(name) or role not in ROLES:
                        continue
                    must_change = check_password(DEFAULT_PASSWORD, row['salt'], row['hash'])
                    self.users[name] = dict(name=name, role=role, salt=row['salt'], hash=row['hash'],
                                            enabled=bool(row['enabled']), must_change=must_change)
            finally:
                conn.close()
        if 'admin' not in self.users:
            salt, digest = hash_password(DEFAULT_PASSWORD)
            self.users['admin'] = dict(name='admin', role='admin', salt=salt, hash=digest,
                                       enabled=True, must_change=True)
            self.save()

    def save(self):
        if self.path is None:
            return
        conn = open_epc_db(self.path)
        try:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('DELETE FROM web_users')
            for name in sorted(self.users):
                row = self.users[name]
                conn.execute(
                    'INSERT INTO web_users(name, role, salt, hash, enabled) VALUES(?,?,?,?,?)',
                    (row['name'], row['role'], row['salt'], row['hash'], 1 if row['enabled'] else 0))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        _chmod_private(self.path)

    def public(self):
        return [dict(user=row['name'], role=row['role'], enabled='1' if row['enabled'] else '0')
                for row in (self.users[name] for name in sorted(self.users))]

    def get(self, name):
        return self.users.get(name)

    def authenticate(self, name, password):
        row = self.users.get(name)
        if not row:
            check_password(password or '', _DUMMY_SALT, _DUMMY_HASH)
            return None
        ok = check_password(password or '', row['salt'], row['hash'])
        if not ok or not row['enabled']:
            return None
        return row

    def _admin_count(self, skip=None):
        return sum(1 for row in self.users.values()
                   if row['role'] == 'admin' and row['enabled'] and row['name'] != skip)

    def add(self, name, password, role):
        name = validate_username(name)
        validate_password(password)
        if role not in ROLES:
            raise ValueError('权限须为管理员或普通用户')
        if name in self.users:
            raise ValueError('账号已存在')
        salt, digest = hash_password(password)
        self.users[name] = dict(name=name, role=role, salt=salt, hash=digest,
                                enabled=True, must_change=(password == DEFAULT_PASSWORD))
        self.save()
        return self.public()

    def set_password(self, name, password):
        row = self.users.get(name)
        if not row:
            raise ValueError('账号不存在')
        validate_password(password)
        row['salt'], row['hash'] = hash_password(password)
        row['must_change'] = (password == DEFAULT_PASSWORD)
        self.save()

    def change_password(self, name, old, new, confirm):
        row = self.authenticate(name, old)
        if not row:
            raise ValueError('原密码错误')
        if new != confirm:
            raise ValueError('两次输入的新密码不一致')
        if new == old:
            raise ValueError('新密码不能与原密码相同')
        self.set_password(name, new)

    def update(self, name, actor, role=None, enabled=None, password=None):
        row = self.users.get(name)
        if not row:
            raise ValueError('账号不存在')
        if role is not None:
            if role not in ROLES:
                raise ValueError('权限须为管理员或普通用户')
            if row['role'] == 'admin' and role != 'admin' and self._admin_count(skip=name) == 0:
                raise ValueError('至少保留一名启用的管理员')
            row['role'] = role
        if enabled is not None:
            flag = enabled in ('1', 'true', True)
            if row['name'] == actor and not flag:
                raise ValueError('不能停用当前登录账号')
            if row['role'] == 'admin' and row['enabled'] and not flag and self._admin_count(skip=name) == 0:
                raise ValueError('至少保留一名启用的管理员')
            row['enabled'] = flag
        if password:
            self.set_password(name, password)
            return self.public()
        self.save()
        return self.public()

    def delete(self, name, actor):
        row = self.users.get(name)
        if not row:
            raise ValueError('账号不存在')
        if name == actor:
            raise ValueError('不能删除当前登录账号')
        if row['role'] == 'admin' and row['enabled'] and self._admin_count(skip=name) == 0:
            raise ValueError('至少保留一名启用的管理员')
        del self.users[name]
        self.save()
        return self.public()


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat_path = Path('/proc/{}/stat'.format(pid))
    if stat_path.is_file():
        try:
            content = stat_path.read_text(encoding='utf-8', errors='replace')
            rparen = content.rfind(')')
            if rparen != -1 and len(content) > rparen + 2 and content[rparen + 2] == 'Z':
                return False
        except OSError:
            pass
    return True


def _is_epc_pid(pid, binary_name='srsepc_ciot'):
    cmd_path = Path('/proc/{}/cmdline'.format(pid))
    if not cmd_path.is_file():
        return True
    try:
        cmdline = cmd_path.read_bytes().replace(b'\x00', b' ').decode('utf-8', errors='replace')
    except OSError:
        return False
    return binary_name in cmdline


def _is_ntn_launcher_pid(pid):
    cmd_path = Path('/proc/{}/cmdline'.format(pid))
    if not cmd_path.is_file():
        return True
    try:
        cmdline = cmd_path.read_bytes().replace(b'\x00', b' ').decode('utf-8', errors='replace')
    except OSError:
        return False
    return 'start-spaceborne.sh' in cmdline


class CoreProcess:
    def __init__(self, demo=False, db_path=None):
        self.demo = demo
        root = Path(os.environ.get('NTN_ROOT') or ROOT.parent)
        self.root = root
        self.binary = Path(os.environ.get('EPC_BIN', str(root / 'builddir' / 'src' / 'srsepc_ciot')))
        self.db_path = Path(db_path or os.environ.get('EPC_DB', str(root / 'data' / 'epc.db')))
        self.log = Path(os.environ.get('EPC_LOG', str(root / 'builddir' / 'srsepc.log')))
        self.pidfile = Path(os.environ.get('EPC_PIDFILE', str(root / 'builddir' / 'srsepc.pid')))
        self.ntn_pidfile = Path(os.environ.get('NTN_PIDFILE', str(root / 'run' / 'ntn.pid')))
        self.proc = None

    def launcher_pid(self):
        env_raw = os.environ.get('NTN_LAUNCHER_PID', '').strip()
        if env_raw:
            try:
                pid = int(env_raw)
                if pid > 1 and _pid_alive(pid):
                    return pid
            except ValueError:
                pass
        if self.ntn_pidfile.is_file() and not self.ntn_pidfile.is_symlink():
            try:
                pid = int(self.ntn_pidfile.read_text(encoding='utf-8').strip())
                if pid > 1 and _pid_alive(pid) and _is_ntn_launcher_pid(pid):
                    return pid
            except (OSError, ValueError):
                pass
        return None

    def current_pid(self):
        if self.proc is not None:
            self.proc.poll()
        if not self.pidfile.is_file():
            return None
        try:
            pid = int(self.pidfile.read_text(encoding='utf-8').strip())
        except (OSError, ValueError):
            return None
        return pid if pid > 1 else None

    def restart(self):
        if self.demo:
            return dict(ok=True, demo=True, pid='')
        if os.name != 'posix':
            raise ValueError('重启核心网需要 Linux')
        if self.db_path.is_symlink() or not self.db_path.is_file():
            raise ValueError('数据库须为普通文件')
        lpid = self.launcher_pid()
        if lpid:
            try:
                os.kill(lpid, getattr(signal, 'SIGUSR1', 10))
            except OSError:
                raise ValueError('向 Open5GS-NTN 守护进程发送热重载信号失败')
            return dict(ok=True, demo=False, pid=str(lpid), mode='ntn-reload')
        if self.binary.is_symlink() or not self.binary.is_file() or not os.access(str(self.binary), os.X_OK):
            raise ValueError('未找到可执行的核心网程序（请通过 scripts/ntn.sh start 启动服务）')
        if self.proc is not None:
            self.proc.poll()
        pid = self.current_pid()
        if pid and _pid_alive(pid) and _is_epc_pid(pid, self.binary.name):
            os.kill(pid, 15)
            for _ in range(40):
                if self.proc is not None:
                    self.proc.poll()
                if not _pid_alive(pid):
                    break
                time.sleep(0.1)
            if _pid_alive(pid):
                os.kill(pid, 9)
                time.sleep(0.2)
                if self.proc is not None:
                    self.proc.poll()
        self.log.parent.mkdir(parents=True, exist_ok=True)
        logf = open(str(self.log), 'ab')
        try:
            proc = subprocess.Popen([str(self.binary), str(self.db_path)], stdout=logf,
                                    stderr=subprocess.STDOUT, start_new_session=True)
        except OSError:
            raise ValueError('无法启动核心网进程')
        finally:
            logf.close()
        self.proc = proc
        time.sleep(0.15)
        if proc.poll() is not None:
            raise ValueError('核心网进程启动后立即退出，请检查配置与日志')
        self.pidfile.write_text(str(proc.pid) + '\n', encoding='utf-8')
        return dict(ok=True, demo=False, pid=str(proc.pid))


def parse_apn_profiles_cfg(raw_profiles, strict=False, default_sgi_net=None):
    pools = []
    if not raw_profiles:
        return pools
    seen_apns = set()
    seen_nets = [default_sgi_net] if default_sgi_net is not None else []
    for item in raw_profiles.split(';'):
        item = item.strip()
        if not item:
            continue
        c1 = item.find(':')
        if c1 <= 0:
            if strict:
                raise ValueError('APN 地址池格式无效: {}'.format(item))
            continue
        c2 = item.find(':', c1 + 1)
        apn_name = item[:c1].strip()
        cidr = (item[c1 + 1:] if c2 == -1 else item[c1 + 1:c2]).strip()
        rest = '' if c2 == -1 else item[c2 + 1:].strip()
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', apn_name):
            if strict:
                raise ValueError('APN 名称无效: {}'.format(apn_name))
            continue
        apn_key = apn_name.lower()
        if apn_key in seen_apns:
            if strict:
                raise ValueError('APN 地址池名称重复: {}'.format(apn_name))
            continue
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            if strict:
                raise ValueError('APN IPv4 子网无效: {}'.format(cidr))
            continue
        if net.prefixlen < 8 or net.prefixlen > 30 or net.num_addresses < 4:
            if strict:
                raise ValueError('APN IPv4 子网掩码须在 /8 到 /30 之间: {}'.format(cidr))
            continue
        if strict and any(net.overlaps(other) for other in seen_nets):
            raise ValueError('APN IPv4 子网与默认池或其他 APN 重叠: {}'.format(cidr))

        isolate = False
        rest_no_iso = rest
        while rest_no_iso:
            m = re.search(r'(?:^|:)(isolate(?:_ues)?=([^:]+))(?=:|$)', rest_no_iso, flags=re.IGNORECASE)
            if not m:
                break
            kv = m.group(2).strip().lower()
            if kv in ('1', 'true', 'yes', 'on'):
                isolate = True
            elif kv in ('0', 'false', 'no', 'off'):
                isolate = False
            elif strict:
                raise ValueError('APN 隔离参数无效: {}'.format(m.group(1)))
            start_idx, end_idx = m.start(1), m.end(1)
            if start_idx > 0 and rest_no_iso[start_idx - 1] == ':':
                start_idx -= 1
            elif end_idx < len(rest_no_iso) and rest_no_iso[end_idx] == ':':
                end_idx += 1
            rest_no_iso = (rest_no_iso[:start_idx] + rest_no_iso[end_idx:]).strip()

        ipv6_prefix = ''
        if rest_no_iso:
            v6_tok = rest_no_iso[5:].strip() if rest_no_iso.lower().startswith('ipv6=') else rest_no_iso.strip()
            try:
                v6_net = ipaddress.IPv6Network(v6_tok if '/' in v6_tok else v6_tok + '/64', strict=False)
                if v6_net.prefixlen != 64:
                    raise ValueError('prefixlen')
                ipv6_prefix = str(v6_net)
            except ValueError:
                if strict:
                    raise ValueError('APN IPv6 /64 前缀无效: {}'.format(rest_no_iso))
                ipv6_prefix = ''

        seen_apns.add(apn_key)
        seen_nets.append(net)
        gw = IPv4(int(net.network_address) + 1)
        pools.append(dict(apn=apn_name, net=net, gateway=gw, ipv6_prefix=ipv6_prefix,
                          capacity=max(1, int(net.num_addresses) - 3), isolate_ues=isolate))
    return pools


def admin_http_call(admin_url, method, path, payload=None, timeout=None):
    if not admin_url:
        raise OSError('admin_disabled')
    parsed = urlparse(admin_url if '://' in admin_url else 'http://' + admin_url)
    host = parsed.hostname or '127.0.0.1'
    port = parsed.port or 80
    headers = {'Accept': 'application/json'}
    token = os.environ.get('EPC_ADMIN_TOKEN', '')
    if token:
        headers['X-EPC-Admin-Token'] = token
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        headers['Content-Type'] = 'application/json; charset=utf-8'
    eff_timeout = (0.25 if os.name != 'posix' else 1.5) if timeout is None else timeout
    conn = http.client.HTTPConnection(host, port, timeout=eff_timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode('utf-8', errors='replace')
        data = json.loads(raw) if raw.strip().startswith('{') else {'raw': raw}
        return resp.status, data
    finally:
        conn.close()


def _pack_sqn_wal_record(imsi_int, sqn_int):
    head = struct.pack('=Q', imsi_int) + (sqn_int & 0xFFFFFFFFFFFF).to_bytes(6, 'big')
    return head + bytes((b ^ 0xFF) for b in head)


def _purge_sqn_wal(db_path, imsi_str, new_sqn_hex=None):
    if db_path is None:
        return
    wal_path = Path(str(db_path) + '.sqn')
    if not wal_path.is_file() or wal_path.is_symlink():
        return
    target_imsi = int(imsi_str, 10)
    raw = wal_path.read_bytes()
    full_bytes = (len(raw) // 28) * 28
    kept = bytearray()
    for off in range(0, full_bytes, 28):
        rec = raw[off:off + 28]
        if any((rec[i] ^ rec[14 + i]) != 0xFF for i in range(14)):
            if off + 28 == full_bytes:
                break
            continue
        rec_imsi = struct.unpack('=Q', rec[:8])[0]
        if rec_imsi != target_imsi:
            kept.extend(rec)
    if new_sqn_hex is not None:
        kept.extend(_pack_sqn_wal_record(target_imsi, int(new_sqn_hex, 16)))
    with open(str(wal_path), 'r+b') as wf:
        wf.seek(0)
        wf.write(bytes(kept))
        wf.truncate()
        wf.flush()
        try:
            os.fsync(wf.fileno())
        except OSError:
            pass
    _chmod_private(wal_path)


@contextlib.contextmanager
def exclusive(path):
    import fcntl
    with open(str(path) + '.lock', 'a') as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('核心网正在运行，请开启本机管理接口后修改签约')
        yield


def _split_model_records(text):
    return [part.strip() for part in (text or '').replace('\n', ';').split(';') if part.strip()]


def parse_extra_slices(text):
    rows = []
    seen = set()
    for item in _split_model_records(text):
        parts = item.split('|')
        if len(parts) != 2:
            raise ValueError('额外切片格式须为 SST|SD，多项用分号分隔')
        sst, sd = parts[0].strip(), parts[1].strip().lower()
        if not re.fullmatch(r'[0-9]{1,3}', sst) or not 1 <= int(sst) <= 255:
            raise ValueError('额外切片 SST 范围为 1–255')
        if sd and not re.fullmatch(r'[0-9a-f]{6}', sd):
            raise ValueError('额外切片 SD 须为 6 位十六进制')
        key = (int(sst), sd)
        if key in seen:
            continue
        seen.add(key)
        rows.append(key)
    if len(rows) > 7:
        raise ValueError('每个用户最多 8 个切片')
    return rows


def _parse_session_ip_field(raw_ip):
    text = raw_ip.strip()
    if not text or text.lower() == 'dynamic':
        return ''
    parts = [p.strip() for p in text.split(',') if p.strip()]
    if not parts:
        raise ValueError('会话静态 IP 格式无效')
    seen = set()
    norm = []
    for part in parts:
        try:
            ip = ipaddress.ip_address(part)
        except ValueError:
            raise ValueError('会话静态 IP 格式无效')
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.version in seen:
            raise ValueError('会话静态 IP 格式无效')
        seen.add(ip.version)
        norm.append(str(ip))
    return ','.join(norm)


def parse_session_rows(text):
    rows = []
    per_slice = {}
    seen_dnn = set()
    for item in _split_model_records(text):
        parts = [p.strip() for p in item.split('|')]
        if not 7 <= len(parts) <= 11:
            raise ValueError('DNN 会话格式须为 SST|SD|DNN|QCI|ARP|上行kbps|下行kbps[|抢占能力|被抢占|会话类型|静态IP]')
        sst, sd, dnn, qci, arp, ul_s, dl_s = parts[:7]
        sd = sd.lower()
        if not re.fullmatch(r'[0-9]{1,3}', sst) or not 1 <= int(sst) <= 255:
            raise ValueError('会话切片 SST 范围为 1–255')
        if sd and not re.fullmatch(r'[0-9a-f]{6}', sd):
            raise ValueError('会话切片 SD 须为 6 位十六进制')
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,63}', dnn):
            raise ValueError('DNN / APN 名称无效')
        if not re.fullmatch(r'[0-9]{1,3}', qci) or not 1 <= int(qci) <= 255:
            raise ValueError('会话 QCI / 5QI 范围为 1–255')
        if not re.fullmatch(r'[0-9]{1,2}', arp) or not 1 <= int(arp) <= 15:
            raise ValueError('ARP 优先级范围为 1–15')
        if not re.fullmatch(r'[0-9]{1,8}', ul_s) or not re.fullmatch(r'[0-9]{1,8}', dl_s):
            raise ValueError('会话 AMBR 须为非负整数 kbps')
        cap = None
        if len(parts) > 7 and parts[7] != '':
            if parts[7] not in ('1', '2'):
                raise ValueError('会话 ARP 抢占能力须为 1 或 2')
            cap = int(parts[7])
        vuln = None
        if len(parts) > 8 and parts[8] != '':
            if parts[8] not in ('1', '2'):
                raise ValueError('会话 ARP 被抢占属性须为 1 或 2')
            vuln = int(parts[8])
        stype = None
        if len(parts) > 9 and parts[9] != '':
            if parts[9] not in ('1', '2', '3'):
                raise ValueError('会话类型须为 1(IPv4)、2(IPv6) 或 3(IPv4v6)')
            stype = int(parts[9])
        ip_alloc = _parse_session_ip_field(parts[10]) if len(parts) == 11 else None
        dnn_key = (int(sst), sd, dnn.lower())
        if dnn_key in seen_dnn:
            raise ValueError('同一切片内 DNN 不能重复')
        seen_dnn.add(dnn_key)
        key = (int(sst), sd)
        per_slice[key] = per_slice.get(key, 0) + 1
        if per_slice[key] > 4:
            raise ValueError('每个切片最多 4 个 DNN 会话')
        rows.append((int(sst), sd, dnn, int(qci), int(arp), int(ul_s), int(dl_s),
                     cap, vuln, stype, ip_alloc))
    return rows


def parse_pcc_rows(text):
    rows = []
    per_dnn = {}
    seen_rules = set()
    for item in _split_model_records(text):
        parts = [p.strip() for p in item.split('|')]
        if not 7 <= len(parts) <= 15:
            raise ValueError(
                'PCC 规则格式须为 SST|SD|DNN|规则ID|QCI|优先级|流描述[|方向|MBR上|MBR下|GBR上|GBR下|ARP|抢占|被抢占]')
        sst, sd, dnn, rule_id, qci, precedence, flow = parts[:7]
        sd = sd.lower()
        if not re.fullmatch(r'[0-9]{1,3}', sst) or not 1 <= int(sst) <= 255:
            raise ValueError('PCC 切片 SST 范围为 1–255')
        if sd and not re.fullmatch(r'[0-9a-f]{6}', sd):
            raise ValueError('PCC 切片 SD 须为 6 位十六进制')
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,63}', dnn):
            raise ValueError('PCC DNN 名称无效')
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,48}', rule_id):
            raise ValueError('PCC 规则 ID 无效')
        if not re.fullmatch(r'[0-9]{1,3}', qci) or not 1 <= int(qci) <= 255:
            raise ValueError('PCC QCI / 5QI 范围为 1–255')
        if not re.fullmatch(r'[0-9]{1,5}', precedence):
            raise ValueError('PCC 优先级须为整数')
        if not flow or len(flow) > 160:
            raise ValueError('PCC 流描述不能为空且不超过 160 字符')
        fdir = None
        if len(parts) > 7 and parts[7] != '':
            if parts[7] not in ('1', '2', '3'):
                raise ValueError('PCC 流方向须为 1、2 或 3')
            fdir = int(parts[7])
        rates = [None, None, None, None]
        for idx in range(4):
            pos = 8 + idx
            if len(parts) > pos and parts[pos] != '':
                if not re.fullmatch(r'[0-9]{1,8}', parts[pos]):
                    raise ValueError('PCC MBR/GBR 速率须为非负整数 kbps')
                rates[idx] = int(parts[pos])
        arp = None
        if len(parts) > 12 and parts[12] != '':
            if not re.fullmatch(r'[0-9]{1,2}', parts[12]) or not 1 <= int(parts[12]) <= 15:
                raise ValueError('PCC ARP 优先级范围为 1–15')
            arp = int(parts[12])
        cap = None
        if len(parts) > 13 and parts[13] != '':
            if parts[13] not in ('1', '2'):
                raise ValueError('PCC ARP 抢占能力须为 1 或 2')
            cap = int(parts[13])
        vuln = None
        if len(parts) > 14 and parts[14] != '':
            if parts[14] not in ('1', '2'):
                raise ValueError('PCC ARP 被抢占属性须为 1 或 2')
            vuln = int(parts[14])
        rkey = (int(sst), sd, dnn.lower(), rule_id)
        if rkey in seen_rules:
            raise ValueError('同一 DNN 内 PCC 规则 ID 不能重复')
        seen_rules.add(rkey)
        key = (int(sst), sd, dnn.lower())
        per_dnn[key] = per_dnn.get(key, 0) + 1
        if per_dnn[key] > 8:
            raise ValueError('每个 DNN 最多 8 条 PCC 规则')
        rows.append((int(sst), sd, dnn, rule_id, int(qci), int(precedence), flow,
                     fdir, rates[0], rates[1], rates[2], rates[3], arp, cap, vuln))
    return rows


def parse_ifc_rows(text):
    rows = []
    seen = set()
    for item in _split_model_records(text):
        parts = item.split('|', 3)
        if len(parts) != 4:
            raise ValueError('IFC 格式须为 优先级|AS地址|默认处理|SIP方法')
        priority, server, handling, method = [p.strip() for p in parts]
        if not re.fullmatch(r'[0-9]{1,5}', priority):
            raise ValueError('IFC 优先级须为整数')
        if (not server or len(server) > 128 or any(c in server for c in '<>&"\'')
                or any(ord(c) <= 32 or ord(c) >= 127 for c in server)):
            raise ValueError('IFC 应用服务器地址无效')
        if handling not in ('0', '1'):
            raise ValueError('IFC 默认处理须为 0 或 1')
        if not method or not re.fullmatch(r'[A-Za-z]{1,16}', method):
            raise ValueError('IFC SIP 方法不能为空且须为字母')
        if int(priority) in seen:
            raise ValueError('IFC 优先级不能重复')
        seen.add(int(priority))
        rows.append((int(priority), server, int(handling), method.upper()))
    if len(rows) > 20:
        raise ValueError('每个用户最多 20 条 IFC')
    return rows


def _default_session_cap(dnn, qci):
    return 2 if (str(dnn or '').lower() == 'ims' and int(qci) == 5) else 1


def _resolve_session_row(row, prev_ext=None):
    sst, sd, dnn, qci, arp, ul, dl, cap, vuln, stype, ip_alloc = row
    def_cap = _default_session_cap(dnn, qci)
    if cap is not None:
        res_cap = cap
    elif prev_ext is not None:
        prev_qci, prev_cap = prev_ext[0], prev_ext[1]
        res_cap = 2 if (dnn.lower() == 'ims' and qci == 5 and prev_qci != 5 and prev_cap == 1) else prev_cap
    else:
        res_cap = def_cap
    res_vuln = vuln if vuln is not None else (prev_ext[2] if prev_ext is not None else 1)
    res_stype = stype if stype is not None else (prev_ext[3] if prev_ext is not None else 3)
    res_ip = ip_alloc if ip_alloc is not None else (prev_ext[4] if prev_ext is not None else '')
    return (sst, sd, dnn, qci, arp, ul, dl, res_cap, res_vuln, res_stype, res_ip)


def _format_session_row(resolved):
    sst, sd, dnn, qci, arp, ul, dl, cap, vuln, stype, ip_alloc = resolved
    if (cap, vuln, stype, ip_alloc) == (_default_session_cap(dnn, qci), 1, 3, ''):
        return '{}|{}|{}|{}|{}|{}|{}'.format(sst, sd, dnn, qci, arp, ul, dl)
    return '{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}'.format(
        sst, sd, dnn, qci, arp, ul, dl, cap, vuln, stype, ip_alloc)


_PCC_EXT_DEFAULTS = (3, 0, 0, 0, 0, 8, 1, 1)


def _resolve_pcc_row(row, prev_ext=None):
    ext = []
    for i in range(8):
        val = row[7 + i]
        if val is not None:
            ext.append(val)
        elif prev_ext is not None:
            ext.append(prev_ext[i])
        else:
            ext.append(_PCC_EXT_DEFAULTS[i])
    return row[:7] + tuple(ext)


def _format_pcc_row(resolved):
    if resolved[7:] == _PCC_EXT_DEFAULTS:
        return '{}|{}|{}|{}|{}|{}|{}'.format(*resolved[:7])
    return '{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}'.format(*resolved)


def _collect_all_extra_slices(default_sst, default_sd, extra_rows, sess_rows, pcc_rows):
    def_key = (int(default_sst or 1), str(default_sd or '').strip().lower())
    seen = {def_key}
    merged = []
    for sst, sd in extra_rows:
        key = (int(sst), str(sd or '').strip().lower())
        if key not in seen:
            seen.add(key)
            merged.append(key)
    for row in sess_rows:
        key = (int(row[0]), str(row[1] or '').strip().lower())
        if key not in seen:
            seen.add(key)
            merged.append(key)
    for row in pcc_rows:
        key = (int(row[0]), str(row[1] or '').strip().lower())
        if key not in seen:
            seen.add(key)
            merged.append(key)
    if 1 + len(merged) > 8:
        raise ValueError('每个用户最多 8 个切片')
    return def_key, merged


def empty_sub_model():
    return {'extra_slices': '', 'sessions': '', 'pcc_rules': '', 'ifc': ''}


def load_all_sub_models(conn):
    models = {}

    def bucket(imsi):
        return models.setdefault(imsi, empty_sub_model())

    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if 'subscriber_slices' in tables:
        grouped = {}
        for row in conn.execute(
                'SELECT imsi,sst,sd,is_default FROM subscriber_slices '
                'ORDER BY is_default DESC, sst, sd'):
            if int(row['is_default'] or 0):
                continue
            grouped.setdefault(row['imsi'], []).append(
                '{}|{}'.format(int(row['sst']), str(row['sd'] or '').lower()))
        for imsi, items in grouped.items():
            bucket(imsi)['extra_slices'] = ';'.join(items)
    if 'subscriber_sessions' in tables:
        grouped = {}
        for row in conn.execute(
                'SELECT imsi,sst,sd,dnn,qci,arp_priority,arp_preempt_cap,'
                'arp_preempt_vuln,ambr_ul_kbps,ambr_dl_kbps,session_type,ip_alloc '
                'FROM subscriber_sessions ORDER BY sst, sd, dnn'):
            resolved = (
                int(row['sst']), str(row['sd'] or '').lower(), row['dnn'],
                int(row['qci']), int(row['arp_priority']),
                int(row['ambr_ul_kbps']), int(row['ambr_dl_kbps']),
                int(row['arp_preempt_cap'] or _default_session_cap(row['dnn'], row['qci'])),
                int(row['arp_preempt_vuln'] or 1),
                int(row['session_type'] or 3),
                str(row['ip_alloc'] or ''),
            )
            grouped.setdefault(row['imsi'], []).append(_format_session_row(resolved))
        for imsi, items in grouped.items():
            bucket(imsi)['sessions'] = ';'.join(items)
    if 'subscriber_pcc_rules' in tables:
        grouped = {}
        pcc_cols = _table_columns(conn, 'subscriber_pcc_rules')
        has_arp = {'arp_priority', 'arp_preempt_cap', 'arp_preempt_vuln'}.issubset(pcc_cols)
        pcc_sql = (
            'SELECT imsi,sst,sd,dnn,rule_id,qci,precedence,flow,flow_direction,'
            'mbr_ul_kbps,mbr_dl_kbps,gbr_ul_kbps,gbr_dl_kbps'
            + (',arp_priority,arp_preempt_cap,arp_preempt_vuln' if has_arp else '')
            + ' FROM subscriber_pcc_rules ORDER BY sst, sd, dnn, precedence, rule_id'
        )
        for row in conn.execute(pcc_sql):
            resolved = (
                int(row['sst']), str(row['sd'] or '').lower(), row['dnn'],
                row['rule_id'], int(row['qci']), int(row['precedence']),
                row['flow'] or '',
                int(row['flow_direction'] or 3),
                int(row['mbr_ul_kbps'] or 0), int(row['mbr_dl_kbps'] or 0),
                int(row['gbr_ul_kbps'] or 0), int(row['gbr_dl_kbps'] or 0),
                int(row['arp_priority'] or 8) if has_arp else 8,
                int(row['arp_preempt_cap'] or 1) if has_arp else 1,
                int(row['arp_preempt_vuln'] or 1) if has_arp else 1,
            )
            grouped.setdefault(row['imsi'], []).append(_format_pcc_row(resolved))
        for imsi, items in grouped.items():
            bucket(imsi)['pcc_rules'] = ';'.join(items)
    if 'subscriber_ifc' in tables:
        grouped = {}
        for row in conn.execute(
                'SELECT imsi,priority,server_name,default_handling,method '
                'FROM subscriber_ifc ORDER BY priority'):
            grouped.setdefault(row['imsi'], []).append(
                '{}|{}|{}|{}'.format(
                    int(row['priority']), row['server_name'],
                    int(row['default_handling'] or 0), row['method'] or ''))
        for imsi, items in grouped.items():
            bucket(imsi)['ifc'] = ';'.join(items)
    return models


def delete_sub_model(conn, imsi):
    for table in ('subscriber_slices', 'subscriber_sessions',
                  'subscriber_pcc_rules', 'subscriber_ifc'):
        conn.execute('DELETE FROM {} WHERE imsi=?'.format(table), (imsi,))


def purge_orphan_sub_models(conn):
    for table in ('subscriber_slices', 'subscriber_sessions',
                  'subscriber_pcc_rules', 'subscriber_ifc'):
        conn.execute(
            'DELETE FROM {} WHERE imsi NOT IN (SELECT imsi FROM subscribers)'.format(table))


def save_sub_model(conn, imsi, data, default_sst, default_sd, previous):
    previous = previous or empty_sub_model()
    extra_text = data['extra_slices'] if 'extra_slices' in data else previous.get('extra_slices', '')
    sess_text = data['sessions'] if 'sessions' in data else previous.get('sessions', '')
    pcc_text = data['pcc_rules'] if 'pcc_rules' in data else previous.get('pcc_rules', '')
    ifc_text = data['ifc'] if 'ifc' in data else previous.get('ifc', '')
    extra_rows = parse_extra_slices(extra_text)
    sess_rows = parse_session_rows(sess_text)
    pcc_rows = parse_pcc_rows(pcc_text)
    ifc_rows = parse_ifc_rows(ifc_text)

    existing_sess = {}
    for row in conn.execute(
            'SELECT sst,sd,dnn,qci,arp_preempt_cap,arp_preempt_vuln,session_type,ip_alloc '
            'FROM subscriber_sessions WHERE imsi=?', (imsi,)):
        skey = (int(row['sst']), str(row['sd'] or '').lower(), str(row['dnn'] or '').lower())
        existing_sess[skey] = (
            int(row['qci']),
            int(row['arp_preempt_cap'] or _default_session_cap(row['dnn'], row['qci'])),
            int(row['arp_preempt_vuln'] or 1),
            int(row['session_type'] or 3),
            str(row['ip_alloc'] or ''),
        )

    existing_pcc = {}
    for row in conn.execute(
            'SELECT sst,sd,dnn,rule_id,flow_direction,mbr_ul_kbps,mbr_dl_kbps,'
            'gbr_ul_kbps,gbr_dl_kbps,arp_priority,arp_preempt_cap,arp_preempt_vuln '
            'FROM subscriber_pcc_rules WHERE imsi=?', (imsi,)):
        pkey = (int(row['sst']), str(row['sd'] or '').lower(),
                str(row['dnn'] or '').lower(), row['rule_id'])
        existing_pcc[pkey] = (
            int(row['flow_direction'] or 3),
            int(row['mbr_ul_kbps'] or 0), int(row['mbr_dl_kbps'] or 0),
            int(row['gbr_ul_kbps'] or 0), int(row['gbr_dl_kbps'] or 0),
            int(row['arp_priority'] or 8),
            int(row['arp_preempt_cap'] or 1),
            int(row['arp_preempt_vuln'] or 1),
        )

    (def_sst, def_sd), all_extra_slices = _collect_all_extra_slices(
        default_sst, default_sd, extra_rows, sess_rows, pcc_rows)

    resolved_sess = [
        _resolve_session_row(r, existing_sess.get((r[0], r[1], r[2].lower())))
        for r in sess_rows
    ]
    resolved_pcc = [
        _resolve_pcc_row(r, existing_pcc.get((r[0], r[1], r[2].lower(), r[3])))
        for r in pcc_rows
    ]

    delete_sub_model(conn, imsi)
    if all_extra_slices or resolved_sess or resolved_pcc:
        conn.execute(
            'INSERT INTO subscriber_slices(imsi,sst,sd,is_default) VALUES(?,?,?,1)',
            (imsi, def_sst, def_sd))
        for sst, sd in all_extra_slices:
            conn.execute(
                'INSERT INTO subscriber_slices(imsi,sst,sd,is_default) VALUES(?,?,?,0)',
                (imsi, sst, sd))
    for sst, sd, dnn, qci, arp, ul_kbps, dl_kbps, cap, vuln, stype, ip_alloc in resolved_sess:
        conn.execute(
            'INSERT INTO subscriber_sessions('
            'imsi,sst,sd,dnn,qci,arp_priority,arp_preempt_cap,arp_preempt_vuln,'
            'ambr_ul_kbps,ambr_dl_kbps,session_type,ip_alloc) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
            (imsi, sst, sd, dnn, qci, arp, cap, vuln, ul_kbps, dl_kbps, stype, ip_alloc))
    for (sst, sd, dnn, rule_id, qci, precedence, flow,
         fdir, mbr_ul, mbr_dl, gbr_ul, gbr_dl, arp, cap, vuln) in resolved_pcc:
        conn.execute(
            'INSERT INTO subscriber_pcc_rules('
            'imsi,sst,sd,dnn,rule_id,qci,precedence,flow,flow_direction,'
            'mbr_ul_kbps,mbr_dl_kbps,gbr_ul_kbps,gbr_dl_kbps,'
            'arp_priority,arp_preempt_cap,arp_preempt_vuln) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (imsi, sst, sd, dnn, rule_id, qci, precedence, flow,
             fdir, mbr_ul, mbr_dl, gbr_ul, gbr_dl, arp, cap, vuln))
    for priority, server, handling, method in ifc_rows:
        conn.execute(
            'INSERT INTO subscriber_ifc(imsi,priority,server_name,default_handling,method) '
            'VALUES(?,?,?,?,?)',
            (imsi, priority, server, handling, method))
    return {
        'extra_slices': ';'.join('{}|{}'.format(sst, sd) for sst, sd in all_extra_slices),
        'sessions': ';'.join(_format_session_row(row) for row in resolved_sess),
        'pcc_rules': ';'.join(_format_pcc_row(row) for row in resolved_pcc),
        'ifc': ';'.join('{}|{}|{}|{}'.format(*row) for row in ifc_rows),
    }


class Database:
    def __init__(self, db_path=None):
        self.demo = db_path is None
        self.locked = False
        self.admin_url = os.environ.get('EPC_ADMIN_URL', '').strip()
        self.mme_admin_url = ''
        self.amf_admin_url = ''
        self._active_admin_url = ''
        self.admin_online = False
        self.mme_online = False
        self.amf_online = False
        self.apn_profiles = []
        self.rows = {}
        self.sub_model = {}
        self.signature = None
        self._migrated_path = None
        self.path = None if db_path is None else Path(db_path)
        if self.demo:
            self.core = read_core_config(None)
            self.gateway, self.capacity = IPv4('172.16.0.1'), 32768
            demo_apns = ['*', 'iot.meter', 'iot.alarm', 'srsapn']
            for i in range(1, 129):
                imsi = str(460001000000000 + i)
                address = str(self.gateway + i) if i % 4 == 0 else 'dynamic'
                allowed_apn = demo_apns[i % len(demo_apns)]
                allowed_tac = '*' if i % 3 else '301;302'
                ambr = '64:128' if i % 5 == 0 else '0:0'
                self.rows[imsi] = ['IoT-{:04}'.format(i), 'mil', imsi, '0' * 32, 'opc', '0' * 32,
                                   '8000', '0' * 12, '7', address, allowed_apn, allowed_tac, ambr, '1']
        else:
            if os.name != 'posix':
                raise ValueError('真实 HSS 需要 Linux 文件锁')
            if self.path.exists() and self.path.is_symlink():
                raise ValueError('数据库须为普通文件')
            created_now = not self.path.exists()
            init_runtime_db(self.path)
            conn = open_epc_db(self.path)
            try:
                csv_live = ntn_side_file('user_db.csv')
                imported = import_subscribers_csv(
                    conn, csv_live,
                    ntn_side_file('user_db.csv.example') if created_now else None)
                if imported and csv_live.is_file() and not csv_live.is_symlink():
                    try:
                        os.chmod(str(csv_live), 0o600)
                    except OSError:
                        pass
            finally:
                conn.close()
            self.core = read_core_config(self.path)
            self.gateway = IPv4(self.core['sgi_if_addr'])
            self.capacity = int(self.core['ue_ip_pool_size'])
            self.apn_profiles = parse_apn_profiles_cfg(self.core.get('apn_profiles', ''))
            self.reload_admin_url()
            self.refresh()
        if not 1 <= self.capacity <= 1048574:
            raise ValueError('地址池容量超出范围')
        self.net = subnet(self.gateway, self.capacity)

    def save_core(self, data):
        values = validate_core_config(data)
        new_gw = IPv4(values['sgi_if_addr'])
        new_cap = int(values['ue_ip_pool_size'])
        new_net = subnet(new_gw, new_cap)
        new_profiles = parse_apn_profiles_cfg(values['apn_profiles'], strict=True, default_sgi_net=new_net)
        if not self.demo:
            if self.path is None or self.path.is_symlink() or not self.path.is_file():
                raise ValueError('数据库须为普通文件')
            write_core_config(self.path, values)
        self.gateway = new_gw
        self.capacity = new_cap
        self.apn_profiles = new_profiles
        self.net = new_net
        self.core = values
        self.reload_admin_url()
        return values

    def reload_admin_url(self):
        env_mme = os.environ.get('EPC_ADMIN_URL', '').strip()
        env_amf = os.environ.get('AMF_ADMIN_URL', '').strip()
        if env_mme:
            self.mme_admin_url = env_mme
        else:
            core = getattr(self, 'core', None) or {}
            bind = (core.get('metrics_bind_addr') or '127.0.0.1').strip()
            try:
                port = int(core.get('metrics_port', '9091'))
            except (TypeError, ValueError):
                port = 9091
            self.mme_admin_url = 'http://{}:{}'.format(bind, port) if port > 0 else ''
        self.amf_admin_url = env_amf or 'http://127.0.0.1:9092'
        self.admin_url = self.mme_admin_url or self.amf_admin_url
        return self.admin_url

    def _probe_one_admin(self, url):
        if not url:
            return False
        try:
            code, data = admin_http_call(url, 'GET', '/healthz')
            if code == 200 and isinstance(data, dict) and data.get('ok'):
                return True
        except (OSError, ValueError, json.JSONDecodeError):
            pass
        try:
            code, _ = admin_http_call(url, 'GET', '/api/admin/apns')
            return code == 200
        except (OSError, ValueError, json.JSONDecodeError):
            return False

    def live_admin_urls(self):
        urls = []
        if self.mme_online and self.mme_admin_url:
            urls.append(('mme', self.mme_admin_url))
        if self.amf_online and self.amf_admin_url:
            urls.append(('amf', self.amf_admin_url))
        return urls

    def _snapshots_fresh(self, max_age=6.0):
        now = time.time()
        for env_key in ('EPC_WEB_SNAPSHOT', 'AMF_WEB_SNAPSHOT'):
            raw = os.environ.get(env_key, '').strip()
            if not raw:
                continue
            try:
                if abs(now - Path(raw).stat().st_mtime) <= max_age:
                    return True
            except OSError:
                pass
        return False

    def probe_admin(self):
        if self.demo:
            self.admin_online = True
            self.mme_online = True
            self.amf_online = True
            return True
        self.reload_admin_url()
        self.mme_online = self._probe_one_admin(self.mme_admin_url)
        self.amf_online = self._probe_one_admin(self.amf_admin_url)
        if self.mme_online:
            self.admin_url = self.mme_admin_url
            self._active_admin_url = self.mme_admin_url
        elif self.amf_online:
            self.admin_url = self.amf_admin_url
            self._active_admin_url = self.amf_admin_url
        else:
            self._active_admin_url = ''
        self.admin_online = self.mme_online or self.amf_online
        if self.admin_online:
            self.locked = True
        return self.admin_online

    def refresh(self):
        if self.demo:
            self.admin_online = True
            return
        flock_locked = False
        if self.path is not None:
            try:
                with exclusive(self.path):
                    flock_locked = False
            except ImportError:
                flock_locked = False
            except (OSError, ValueError):
                flock_locked = True
        admin_up = self.probe_admin()
        self.locked = flock_locked or admin_up or self._snapshots_fresh()
        self.read()

    def _normalize_ext(self, ext):
        apns = (ext[0] if len(ext) > 0 and ext[0] else '*').strip()
        tacs = (ext[1] if len(ext) > 1 and ext[1] else '*').strip()
        ambr = (ext[2] if len(ext) > 2 and ext[2] else '0:0').strip()
        en_raw = (ext[3] if len(ext) > 3 and ext[3] != '' else '1').strip().lower()
        if ',' in apns or ',' in tacs or ',' in ambr:
            raise ValueError('扩展策略字段内请使用分号 ; 分隔多个值')
        if not re.fullmatch(r'(\*|[A-Za-z0-9._;-]{1,96})', apns):
            raise ValueError('允许 APN 格式无效（使用 * 或以 ; 分隔的 APN 名称）')
        if not re.fullmatch(r'(\*|[0-9a-fA-FxX;-]{1,64})', tacs):
            raise ValueError('允许 TAC 格式无效（使用 * 或以 ; 分隔的 TAC 编号）')
        if not re.fullmatch(r'[0-9]{1,8}:[0-9]{1,8}', ambr):
            raise ValueError('AMBR 限速格式须为 上行kbps:下行kbps（如 64:128 或 0:0）')
        if en_raw not in ('0', '1', 'true', 'false'):
            raise ValueError('启用状态无效')
        enabled = '1' if en_raw in ('1', 'true') else '0'
        return [apns, tacs, ambr, enabled]

    def _valid_static_ip(self, ip_obj):
        if ip_obj.version == 6:
            prefixes = []
            raw = (self.core or {}).get('sgi_ipv6_prefix') or 'fd00:7372:7365:7063::'
            prefixes.append(raw)
            prefixes.extend(p.get('ipv6_prefix') or '' for p in self.apn_profiles)
            for pref in prefixes:
                if not pref:
                    continue
                try:
                    net = ipaddress.IPv6Network(pref if '/' in pref else pref + '/64', strict=False)
                except ValueError:
                    continue
                if ip_obj in net and ip_obj != net.network_address and ip_obj != (net.network_address + 1):
                    return True
            return False
        if self.net.network_address < ip_obj < self.net.broadcast_address and ip_obj != self.gateway:
            return True
        for pool in self.apn_profiles:
            net = pool['net']
            if net.network_address < ip_obj < net.broadcast_address and ip_obj != pool['gateway']:
                return True
        return False

    def _parse_static_alloc(self, text):
        parts = [p.strip() for p in re.split(r'[,;]', text) if p.strip()]
        if not parts:
            raise ValueError('请输入有效 IPv4 或 IPv6 地址')
        seen = set()
        norm = []
        for part in parts:
            try:
                ip = ipaddress.ip_address(part)
            except ValueError:
                raise ValueError('请输入有效 IPv4 或 IPv6 地址')
            if ip.version in seen:
                raise ValueError('静态地址每种协议最多一个')
            if not self._valid_static_ip(ip):
                raise ValueError('地址须在 SGi 或 APN 子网内且不能为网关、网络或广播地址')
            seen.add(ip.version)
            norm.append(str(ip))
        return ','.join(norm)

    def _db_signature(self):
        if self.path is None or not self.path.is_file():
            return None
        try:
            st = self.path.stat()
            wal = Path(str(self.path) + '-wal')
            wst = wal.stat() if wal.is_file() else None
            return (st.st_mtime_ns, st.st_size, wst.st_mtime_ns if wst else 0, wst.st_size if wst else 0)
        except OSError:
            return None

    def read(self):
        if self.demo:
            return
        sig = self._db_signature()
        if sig is not None and getattr(self, 'signature', None) == sig and self.rows:
            return
        need_migrate = getattr(self, '_migrated_path', None) != self.path
        conn = open_epc_db(self.path, migrate=need_migrate)
        try:
            rows = {}
            ntn_extras = getattr(self, 'ntn_extras', {})
            cols = {r[1] for r in conn.execute('PRAGMA table_info(subscribers)')}
            has_ntn_cols = {'msisdn', 'slice_sst', 'slice_sd'}.issubset(cols)
            sql = (
                'SELECT name,auth,imsi,key_hex,op_type,op_hex,amf,sqn,qci,ip_alloc,'
                'allowed_apns,allowed_tacs,ambr,enabled'
                + (',msisdn,slice_sst,slice_sd' if has_ntn_cols else '')
                + ' FROM subscribers'
            )
            master = load_or_create_key(self.path)
            for item in conn.execute(sql):
                key_plain, _ = unwrap_hex_secret(master, item['key_hex'])
                op_plain, _ = unwrap_hex_secret(master, item['op_hex'])
                row = [item['name'], item['auth'], item['imsi'], key_plain, item['op_type'], op_plain,
                       item['amf'], item['sqn'], str(item['qci']), item['ip_alloc'], item['allowed_apns'],
                       item['allowed_tacs'], item['ambr'], '1' if item['enabled'] else '0']
                if not re.fullmatch('[0-9]{15}', row[2]) or row[2] in rows:
                    raise ValueError('HSS 数据库格式错误或 IMSI 重复')
                if not all(re.fullmatch('[a-fA-F0-9]{%d}' % n, row[i])
                           for i, n in [(3, 32), (5, 32), (6, 4), (7, 12)]):
                    raise ValueError('HSS 鉴权字段格式错误')
                rows[row[2]] = row[:10] + self._normalize_ext(row[10:])
                if has_ntn_cols:
                    ntn_extras[row[2]] = (
                        str(item['msisdn'] or '').lstrip('+'),
                        int(item['slice_sst'] if item['slice_sst'] is not None else 1),
                        str(item['slice_sd'] or '').lower(),
                    )
            self.ntn_extras = ntn_extras
            self.sub_model = load_all_sub_models(conn)
            self._migrated_path = self.path
            self.rows, self.signature = rows, self._db_signature()
        finally:
            conn.close()

    def public(self):
        result = []
        ntn_extras = getattr(self, 'ntn_extras', {})
        for row in self.rows.values():
            full = row if len(row) == 14 else (row[:10] + list(DEFAULT_EXT))
            item = dict((k, v) for k, v in zip(FIELDS, full) if k not in SECRET)
            ul_s, dl_s = item['ambr'].split(':')
            item['ambr_ul'] = ul_s
            item['ambr_dl'] = dl_s
            extra = ntn_extras.get(full[2])
            if extra:
                item['msisdn'] = extra[0]
                item['slice_sst'] = str(extra[1])
                item['slice_sd'] = extra[2]
            else:
                item['msisdn'] = ''
                item['slice_sst'] = '1'
                item['slice_sd'] = ''
            model = getattr(self, 'sub_model', {}).get(full[2], empty_sub_model())
            item['extra_slices'] = model.get('extra_slices', '')
            item['sessions'] = model.get('sessions', '')
            item['pcc_rules'] = model.get('pcc_rules', '')
            item['ifc'] = model.get('ifc', '')
            result.append(item)
        return result

    def _serialize_row(self, row):
        if len(row) >= 14 and row[10:14] != DEFAULT_EXT:
            return ','.join(row[:14])
        return ','.join(row[:10])

    def change(self, data):
        sqlite_db = (not self.demo) and getattr(self, 'path', None) is not None and self.path.suffix == '.db'
        use_live_admin = (not self.demo) and self.locked and self.probe_admin()
        ctx = nullcontext() if (self.demo or sqlite_db or use_live_admin) else exclusive(self.path)
        with ctx:
            if not self.demo:
                self.signature = None
                self.read()
            imsi, action = data.get('imsi', ''), data.get('action')
            if not re.fullmatch('[0-9]{15}', imsi) or int(imsi) == 0:
                raise ValueError('IMSI 须为非零的 15 位数字')
            previous = self.rows.get(imsi)
            if action == 'add' and previous:
                raise ValueError('IMSI 已存在')
            if action != 'add' and not previous:
                raise ValueError('签约用户不存在')
            rows = self.rows.copy()
            ntn_extras = dict(getattr(self, 'ntn_extras', {}))
            sub_model = dict(getattr(self, 'sub_model', {}))
            validated_row = None
            pending_model = None
            sqn_changed = False
            if action == 'delete':
                del rows[imsi]
                ntn_extras.pop(imsi, None)
                sub_model.pop(imsi, None)
            elif action == 'toggle':
                prev_full = previous if len(previous) == 14 else (previous[:10] + list(DEFAULT_EXT))
                next_en = '0' if prev_full[13] == '1' else '1'
                if 'enabled' in data:
                    next_en = '1' if data['enabled'].strip().lower() in ('1', 'true') else '0'
                validated_row = prev_full[:13] + [next_en]
                rows[imsi] = validated_row
            elif action in ('add', 'edit'):
                prev_full = (previous if len(previous) == 14 else (previous[:10] + list(DEFAULT_EXT))) if previous else None
                base = [data.get(k, '').strip() for k in BASE_FIELDS]
                sqn_in = base[7]
                if prev_full:
                    if sqn_in and sqn_in.lower() != prev_full[7].lower():
                        sqn_changed = True
                        base[7] = sqn_in
                    else:
                        base[7] = prev_full[7]
                    if prev_full[4] != base[4] and not base[5]:
                        raise ValueError('变更 OP 类型须重新输入 OP 或 OPc')
                    for i in (3, 5):
                        base[i] = base[i] or prev_full[i]
                else:
                    sqn_changed = True
                    base[7] = sqn_in or '000000000000'
                if not re.fullmatch(r'[\w .-]{1,48}', base[0]):
                    raise ValueError('名称仅允许文字、数字、空格和 _ . -')
                if base[1] not in ('mil', 'xor') or base[4] not in ('op', 'opc'):
                    raise ValueError('鉴权配置无效')
                for i, size in [(3, 32), (5, 32), (6, 4), (7, 12)]:
                    if not re.fullmatch('[a-fA-F0-9]{%d}' % size, base[i]):
                        raise ValueError('{} 须为 {} 位十六进制'.format(BASE_FIELDS[i].upper(), size))
                if not re.fullmatch('[0-9]{1,3}', base[8]) or not 1 <= int(base[8]) <= 255:
                    raise ValueError('QCI 范围为 1–255')
                if base[9] != 'dynamic':
                    base[9] = self._parse_static_alloc(base[9])
                    wanted = set(base[9].split(','))
                    for row in rows.values():
                        if row[2] == imsi or row[9] == 'dynamic':
                            continue
                        if wanted.intersection(row[9].split(',')):
                            raise ValueError('静态 IP 已被占用')
                ambr_in = data.get('ambr', '').strip()
                if not ambr_in and ('ambr_ul' in data or 'ambr_dl' in data):
                    ambr_in = '{}:{}'.format(data.get('ambr_ul', '0').strip() or '0',
                                             data.get('ambr_dl', '0').strip() or '0')
                raw_ext = [
                    data.get('allowed_apns', prev_full[10] if prev_full else '*'),
                    data.get('allowed_tacs', prev_full[11] if prev_full else '*'),
                    ambr_in or (prev_full[12] if prev_full else '0:0'),
                    data.get('enabled', prev_full[13] if prev_full else '1'),
                ]
                ext = self._normalize_ext(raw_ext)
                validated_row = base + ext
                rows[imsi] = validated_row
                prev_ntn = ntn_extras.get(imsi, ('', 1, ''))
                msisdn_in = data.get('msisdn', prev_ntn[0]).strip()
                if msisdn_in and not re.fullmatch(r'\+?[0-9]{5,15}', msisdn_in):
                    raise ValueError('MSISDN 号码格式无效')
                sst_raw = str(data.get('slice_sst', str(prev_ntn[1]))).strip() or '1'
                if not re.fullmatch(r'[0-9]{1,3}', sst_raw) or not 1 <= int(sst_raw) <= 255:
                    raise ValueError('5G 切片 SST 范围为 1–255')
                sd_in = data.get('slice_sd', prev_ntn[2]).strip()
                if sd_in and not re.fullmatch(r'[0-9a-fA-F]{6}', sd_in):
                    raise ValueError('5G 切片 SD 须为 6 位十六进制')
                ntn_extras[imsi] = (msisdn_in.lstrip('+'), int(sst_raw), sd_in.lower())
                pending_model = {
                    'extra_slices': data.get('extra_slices', sub_model.get(imsi, empty_sub_model())['extra_slices']),
                    'sessions': data.get('sessions', sub_model.get(imsi, empty_sub_model())['sessions']),
                    'pcc_rules': data.get('pcc_rules', sub_model.get(imsi, empty_sub_model())['pcc_rules']),
                    'ifc': data.get('ifc', sub_model.get(imsi, empty_sub_model())['ifc']),
                }
                ex_rows = parse_extra_slices(pending_model['extra_slices'])
                se_rows = parse_session_rows(pending_model['sessions'])
                pc_rows = parse_pcc_rows(pending_model['pcc_rules'])
                parse_ifc_rows(pending_model['ifc'])
                _collect_all_extra_slices(int(sst_raw), sd_in.lower(), ex_rows, se_rows, pc_rows)
            else:
                raise ValueError('操作无效')
            if not self.demo:
                conn = open_epc_db(self.path)
                try:
                    master = load_or_create_key(self.path)
                    conn.execute('BEGIN IMMEDIATE')
                    if action == 'delete':
                        delete_sub_model(conn, imsi)
                        conn.execute('DELETE FROM subscribers WHERE imsi=?', (imsi,))
                    elif action == 'toggle':
                        cur_row = conn.execute(
                            'SELECT sqn FROM subscribers WHERE imsi=?', (imsi,)).fetchone()
                        if not cur_row:
                            raise ValueError('签约用户不存在')
                        if cur_row['sqn']:
                            validated_row[7] = cur_row['sqn']
                        conn.execute(
                            'UPDATE subscribers SET enabled=? WHERE imsi=?',
                            (0 if validated_row[13] == '0' else 1, imsi))
                    elif action == 'add':
                        if conn.execute('SELECT 1 FROM subscribers WHERE imsi=?', (imsi,)).fetchone():
                            raise ValueError('IMSI 已存在')
                        nx = ntn_extras.get(imsi, ('', 1, ''))
                        conn.execute(
                            'INSERT INTO subscribers('
                            'imsi,name,auth,key_hex,op_type,op_hex,amf,sqn,qci,ip_alloc,'
                            'allowed_apns,allowed_tacs,ambr,enabled,msisdn,slice_sst,slice_sd,'
                            'imeisv,mme_host,mme_realm,purge_flag) '
                            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (imsi, validated_row[0], validated_row[1],
                             wrap_hex_secret(master, validated_row[3]), validated_row[4],
                             wrap_hex_secret(master, validated_row[5]), validated_row[6],
                             validated_row[7], int(validated_row[8]), validated_row[9],
                             validated_row[10], validated_row[11], validated_row[12],
                             0 if validated_row[13] == '0' else 1,
                             nx[0], int(nx[1]), nx[2], '', '', '', 0))
                        sub_model[imsi] = save_sub_model(
                            conn, imsi, pending_model, nx[1], nx[2], None)
                    elif action == 'edit':
                        cur_row = conn.execute(
                            'SELECT sqn, imeisv, mme_host, mme_realm, purge_flag '
                            'FROM subscribers WHERE imsi=?', (imsi,)).fetchone()
                        if not cur_row:
                            raise ValueError('签约用户不存在')
                        final_sqn = validated_row[7] if sqn_changed else (cur_row['sqn'] or validated_row[7])
                        validated_row[7] = final_sqn
                        nx = ntn_extras.get(imsi, ('', 1, ''))
                        conn.execute(
                            'UPDATE subscribers SET '
                            'name=?,auth=?,key_hex=?,op_type=?,op_hex=?,amf=?,sqn=?,qci=?,'
                            'ip_alloc=?,allowed_apns=?,allowed_tacs=?,ambr=?,enabled=?,'
                            'msisdn=?,slice_sst=?,slice_sd=? WHERE imsi=?',
                            (validated_row[0], validated_row[1],
                             wrap_hex_secret(master, validated_row[3]), validated_row[4],
                             wrap_hex_secret(master, validated_row[5]), validated_row[6],
                             final_sqn, int(validated_row[8]), validated_row[9],
                             validated_row[10], validated_row[11], validated_row[12],
                             0 if validated_row[13] == '0' else 1,
                             nx[0], int(nx[1]), nx[2], imsi))
                        sub_model[imsi] = save_sub_model(
                            conn, imsi, pending_model, nx[1], nx[2], sub_model.get(imsi))
                    purge_orphan_sub_models(conn)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()
                if action == 'delete':
                    _purge_sqn_wal(self.path, imsi, new_sqn_hex=None)
                elif sqn_changed and validated_row is not None:
                    _purge_sqn_wal(self.path, imsi, new_sqn_hex=validated_row[7])
                _chmod_private(self.path)
                self.signature = self._db_signature()
                removed_or_disabled = [imsi] if (
                    action == 'delete' or (validated_row is not None and validated_row[13] == '0')
                ) else []
                self._sync_core_subscribers(removed_or_disabled)
            if self.demo and pending_model is not None:
                prev_m = sub_model.get(imsi, empty_sub_model())
                prev_sess = {}
                for pr in parse_session_rows(prev_m.get('sessions', '')):
                    rs = _resolve_session_row(pr)
                    prev_sess[(rs[0], rs[1], rs[2].lower())] = (rs[3], rs[7], rs[8], rs[9], rs[10])
                prev_pcc = {}
                for pr in parse_pcc_rows(prev_m.get('pcc_rules', '')):
                    rp = _resolve_pcc_row(pr)
                    prev_pcc[(rp[0], rp[1], rp[2].lower(), rp[3])] = rp[7:]
                nx = ntn_extras.get(imsi, ('', 1, ''))
                ex_rows = parse_extra_slices(pending_model['extra_slices'])
                se_rows = parse_session_rows(pending_model['sessions'])
                pc_rows = parse_pcc_rows(pending_model['pcc_rules'])
                if_rows = parse_ifc_rows(pending_model['ifc'])
                _, merged_ex = _collect_all_extra_slices(nx[1], nx[2], ex_rows, se_rows, pc_rows)
                res_se = [_resolve_session_row(r, prev_sess.get((r[0], r[1], r[2].lower()))) for r in se_rows]
                res_pc = [_resolve_pcc_row(r, prev_pcc.get((r[0], r[1], r[2].lower(), r[3]))) for r in pc_rows]
                sub_model[imsi] = {
                    'extra_slices': ';'.join('{}|{}'.format(sst, sd) for sst, sd in merged_ex),
                    'sessions': ';'.join(_format_session_row(r) for r in res_se),
                    'pcc_rules': ';'.join(_format_pcc_row(r) for r in res_pc),
                    'ifc': ';'.join('{}|{}|{}|{}'.format(*r) for r in if_rows),
                }
            self.rows = rows
            self.ntn_extras = ntn_extras
            self.sub_model = sub_model

    def _sync_core_subscribers(self, removed_or_disabled=()):
        if self.demo:
            return
        if isinstance(removed_or_disabled, str):
            removed_or_disabled = [removed_or_disabled]
        self.reload_admin_url()
        targets = []
        for nf, url in (('mme', self.mme_admin_url), ('amf', self.amf_admin_url)):
            if url and url not in [u for _, u in targets]:
                targets.append((nf, url))
        reachable = []
        errors = []
        for nf, url in targets:
            try:
                code, resp = admin_http_call(url, 'POST', '/api/admin/subscribers/reload', {})
            except (OSError, ValueError):
                continue
            if code == 200 and isinstance(resp, dict) and resp.get('ok'):
                reachable.append((nf, url))
            else:
                errors.append((resp or {}).get('error', code) if isinstance(resp, dict) else code)
        self.mme_online = any(nf == 'mme' for nf, _ in reachable)
        self.amf_online = any(nf == 'amf' for nf, _ in reachable)
        self.admin_online = bool(reachable)
        if self.mme_online:
            self.admin_url = self.mme_admin_url
            self._active_admin_url = self.mme_admin_url
        elif self.amf_online:
            self.admin_url = self.amf_admin_url
            self._active_admin_url = self.amf_admin_url
        if self.admin_online:
            self.locked = True
        if errors and not reachable:
            raise ValueError('核心网未能从数据库同步签约: {}'.format(errors[0]))
        for imsi in removed_or_disabled:
            for _nf, url in reachable:
                try:
                    admin_http_call(url, 'POST', '/api/admin/ue', dict(action='detach', imsi=imsi))
                except (OSError, ValueError):
                    pass


UE_RATS = ('ntn5gc', 'tn5gc', 'lte', 'iot')


def classify_ue_rat(meta, amf_ntn=True):
    """Map a live/demo UE onto NTN 5GC, TN 5GC, LTE EPC or IoT EPC."""
    meta = meta or {}
    rat = str(meta.get('rat') or '')
    if rat in UE_RATS:
        return rat
    mode = str(meta.get('mode') or '')
    apn = str(meta.get('apn') or '').lower()
    if mode in ('NR', 'VoNR', '5G'):
        return 'ntn5gc' if amf_ntn else 'tn5gc'
    if mode in ('CP', 'Non-IP') or 'iot' in apn or apn.startswith('nb'):
        return 'iot'
    return 'lte'


def annotate_ue_rats(ue_meta, core=None):
    amf_ntn = str((core or {}).get('amf_ntn_enabled', 'true')).lower() == 'true'
    for meta in (ue_meta or {}).values():
        meta['rat'] = classify_ue_rat(meta, amf_ntn)
    return ue_meta


class Monitor:
    def __init__(self, db, snapshot=None):
        self.db, self.snapshot = db, snapshot
        amf_snap = os.environ.get('AMF_WEB_SNAPSHOT', '').strip()
        if amf_snap:
            self.amf_snapshot = Path(amf_snap)
        elif snapshot is not None:
            self.amf_snapshot = snapshot.parent / 'status-amf.tsv'
        else:
            self.amf_snapshot = None
        self.last, self.previous = None, {}
        self.history, self.recovered = deque(maxlen=300), deque(maxlen=200)
        self.active = {}
        self.audit = deque(maxlen=500)
        self.samples = deque(maxlen=65)
        self.limits = dict(free=10, setup=10, expired=100)
        self.state = {}
        self.failures = None
        self.demo_ue_overrides = {}
        self.demo_sms = []
        self.demo_sms_id = 1
        if db.demo:
            self.demo_epoch = int(time.time()) - 120
            imsis = [row[2] for row in list(db.rows.values())[:3]]
            now = int(time.time())
            if len(imsis) >= 2:
                self.demo_sms = [
                    dict(id=1, from_imsi=imsis[0], to_imsi=imsis[1], dest=imsis[1],
                         text='meter report ok', state='delivered', ts=now - 80),
                    dict(id=2, from_imsi='000000000000000', to_imsi=imsis[0], dest=imsis[0],
                         text='network ping', state='stored', ts=now - 20),
                ]
                self.demo_sms_id = 3
            for t in range(int(time.time()) - 120, int(time.time())):
                self.update(t)

    @property
    def events(self):
        return sorted(self.active.values(), key=lambda e: -e['time']) + list(self.recovered)

    def record(self, action, target, result='成功'):
        self.audit.appendleft(dict(time=int(time.time()), action=action, target=target, result=result))

    def configure(self, data):
        limits = {}
        for key, maximum in [('free', 99), ('setup', 1000000), ('expired', 1000000)]:
            value = data.get(key, '')
            if not re.fullmatch('[0-9]{1,7}', value) or not 1 <= int(value) <= maximum:
                raise ValueError('阈值超出范围')
            limits[key] = int(value)
        self.limits = limits
        self.record('调整阈值', '可用地址 {free}% · S1 建链失败 {setup} · 下行缓存过期 {expired}'.format(**limits))

    def _admin_urls_for_imsi(self, imsi):
        urls = list(self.db.live_admin_urls())
        meta = (self.state.get('ue_meta') or {}).get(imsi) or {}
        mode = str(meta.get('mode') or '')
        prefer = 'amf' if mode in ('NR', 'VoNR', '5G') else 'mme' if mode else ''
        if prefer:
            urls.sort(key=lambda item: 0 if item[0] == prefer else 1)
        return urls

    def ue_action(self, data):
        imsi = data.get('imsi', '').strip()
        action = data.get('action', '').strip()
        if not re.fullmatch('[0-9]{15}', imsi):
            raise ValueError('IMSI 格式无效')
        if action not in ('detach', 'release_s1', 'page', 'disable_and_detach'):
            raise ValueError('在线控制操作无效')
        if self.db.demo:
            users_map = {u[0]: u for u in self.state.get('users', [])}
            if action == 'disable_and_detach':
                if imsi in self.db.rows:
                    self.db.change(dict(action='toggle', imsi=imsi, enabled='0'))
                self.demo_ue_overrides[imsi] = 'detached'
            else:
                cur = users_map.get(imsi)
                if not cur:
                    raise ValueError('终端当前不在线')
                if action == 'detach':
                    self.demo_ue_overrides[imsi] = 'detached'
                elif action == 'release_s1':
                    if cur[2] != 'Connected':
                        raise ValueError('终端已处于空闲或 PSM 状态')
                    self.demo_ue_overrides[imsi] = 'Idle'
                elif action == 'page':
                    if cur[2] == 'Connected':
                        raise ValueError('终端已处于连接态，无需寻呼')
                    if cur[2] == 'PSM':
                        raise ValueError('终端处于 PSM 休眠态，等待 TAU 唤醒')
                    self.demo_ue_overrides[imsi] = 'Connected'
            next_now = max(int(time.time()), (self.last // 1000 if self.last else 0) + 1)
            self.last = None
            self.update(next_now)
            return
        if action == 'disable_and_detach' and imsi in self.db.rows:
            self.db.change(dict(action='toggle', imsi=imsi, enabled='0'))
        if not self.db.probe_admin():
            if action == 'disable_and_detach':
                self.db.signature = None
                self.db.read()
                return
            raise ValueError('未连接核心网本机管理接口，请确认 MME(:9091) 或 AMF(:9092) 已启动')
        ordered = self._admin_urls_for_imsi(imsi)
        last_err = 'ue_not_online'
        last_code = 200
        saw_success = False
        for _nf, url in ordered:
            try:
                code, resp = admin_http_call(url, 'POST', '/api/admin/ue',
                                             dict(action=action, imsi=imsi))
            except OSError:
                continue
            last_code, last_err = code, (resp or {}).get('error', str(code))
            if code == 200 and resp.get('ok'):
                saw_success = True
                if action != 'disable_and_detach':
                    break
            elif last_err not in ('ue_not_online', 'ue_not_registered'):
                break
        if not saw_success:
            friendly = {
                'ue_not_online': '终端当前不在线',
                'ue_not_registered': '终端当前未注册在线',
                'ue_already_idle': '终端已处于空闲态',
                'ue_already_connected': '终端已处于连接态',
                'ue_in_psm': '终端处于 PSM 休眠态，不可直接寻呼',
                'no_matching_enb_for_tai': '终端所属 TAC 当前无在线基站',
            }.get(last_err, '执行失败 ({})'.format(last_err if last_code == 200 else last_code))
            if action == 'disable_and_detach' and last_err in ('ue_not_online', 'ue_not_registered'):
                self.db.signature = None
                self.db.read()
                return
            raise ValueError(friendly)
        if action == 'disable_and_detach':
            self.db.signature = None
            self.db.read()

    def list_sms(self):
        if self.db.demo:
            return list(reversed(self.demo_sms[-100:]))
        if not self.db.probe_admin():
            raise ValueError('未连接核心网本机管理接口，请确认 MME(:9091) 或 AMF(:9092) 已启动')
        rows, seen = [], set()
        any_ok = False
        for nf, url in self.db.live_admin_urls():
            try:
                code, resp = admin_http_call(url, 'GET', '/api/admin/sms')
            except OSError:
                continue
            if code != 200 or not isinstance(resp, dict):
                continue
            any_ok = True
            for item in resp.get('sms') or []:
                rec = dict(
                    id=int(item.get('id') or 0),
                    from_imsi=str(item.get('from') or ''),
                    to_imsi=str(item.get('to') or ''),
                    dest=str(item.get('dest') or ''),
                    text=str(item.get('text') or ''),
                    state=str(item.get('state') or ''),
                    ts=int(item.get('ts') or 0),
                    nf=nf,
                )
                key = (rec['nf'], rec['id'], rec['from_imsi'], rec['to_imsi'], rec['ts'], rec['text'])
                if key in seen:
                    continue
                seen.add(key)
                rows.append(rec)
        if not any_ok:
            raise ValueError('读取短信记录失败')
        rows.sort(key=lambda r: r.get('ts') or 0, reverse=True)
        return rows

    def send_sms(self, data):
        imsi = data.get('imsi', '').strip()
        text = data.get('text', '').strip()
        if not re.fullmatch('[0-9]{15}', imsi):
            raise ValueError('IMSI 须为 15 位数字')
        if not text or len(text) > 160 or any(ord(ch) < 32 for ch in text):
            raise ValueError('短信内容须为 1 到 160 个可见字符')
        if self.db.demo:
            if imsi not in self.db.rows:
                raise ValueError('目标 IMSI 未签约')
            online = any(u[0] == imsi for u in self.state.get('users', []))
            rec = dict(id=self.demo_sms_id, from_imsi='000000000000000', to_imsi=imsi, dest=imsi,
                       text=text, state='delivered' if online else 'stored', ts=int(time.time()))
            self.demo_sms_id += 1
            self.demo_sms.append(rec)
            if len(self.demo_sms) > 500:
                self.demo_sms = self.demo_sms[-500:]
            return rec
        if not self.db.probe_admin():
            raise ValueError('未连接核心网本机管理接口，请确认 MME(:9091) 或 AMF(:9092) 已启动')
        last_err = 'sms_failed'
        for _nf, url in self._admin_urls_for_imsi(imsi):
            try:
                code, resp = admin_http_call(url, 'POST', '/api/admin/sms',
                                             dict(imsi=imsi, text=text))
            except OSError:
                continue
            if code == 200 and resp.get('ok'):
                return True
            last_err = (resp or {}).get('error', str(code))
            if last_err not in ('ue_not_registered', 'sms_failed'):
                break
        friendly = {
            'invalid_sms': '短信号码或内容无效',
            'unknown_subscriber': '目标 IMSI 未签约或已停用',
            'ue_not_registered': '目标终端未在网注册',
            'sms_failed': '短信已保存，目标终端当前不可达',
        }.get(last_err, '下发失败 ({})'.format(last_err))
        raise ValueError(friendly)

    def performance(self, stamp, metrics):
        if self.samples and (not stamp or stamp < self.samples[-1][0]):
            self.samples.clear()
        if not stamp or not metrics:
            return {}, 0
        self.samples.append((stamp, metrics))
        while len(self.samples) > 1 and stamp - self.samples[0][0] > 60000:
            self.samples.popleft()
        start, baseline = self.samples[0]
        delta = {k: v - baseline[k] for k, v in metrics.items()
                 if k in baseline and v >= baseline[k] and stamp > start}
        return delta, (stamp - start) // 1000

    def sample(self, now):
        users, bases = [], []
        ue_meta, enb_meta, apns = {}, {}, []
        metrics = {}
        if self.db.demo:
            for i in range(8):
                enb_id = str(10001 + i)
                primary_tac = 301 + (i // 4)
                extra_tac = 301 + ((i // 4 + 1) % 3)
                tacs = [str(primary_tac)] if i % 2 == 0 else [str(primary_tac), str(extra_tac)]
                bases.append([enb_id, str(51 + i), str(primary_tac), 'LTE-Site-{:02}'.format(i + 1)])
                enb_meta[enb_id] = dict(tacs=tacs)
            for i in range(4):
                gnb_id = 'n{}'.format(201 + i)
                tac = str(7 + (i % 3))
                bases.append([gnb_id, str(81 + i), tac, 'gNB-Site-{:02}'.format(i + 1)])
                enb_meta[gnb_id] = dict(tacs=[tac])
            leases = {r[9] for r in self.db.rows.values() if r[9] != 'dynamic'}
            candidate = self.db.gateway + 500
            apn_counts = {'srsapn': 0, 'iot.meter': 0, 'iot.alarm': 0}
            meter_idx, alarm_idx = 2, 2
            for i, row in enumerate(list(self.db.rows.values())[:86]):
                imsi = row[2]
                if len(row) >= 14 and row[13] == '0':
                    continue
                override = self.demo_ue_overrides.get(imsi)
                if override == 'detached':
                    continue
                if i >= 74:
                    rat, mode, apn = 'iot', ('Non-IP' if i % 11 == 0 else 'CP'), (
                        'iot.alarm' if i % 2 else 'iot.meter')
                    state = override or 'PSM'
                elif i % 4 == 0:
                    rat, mode, apn = 'ntn5gc', ('VoNR' if i % 8 == 0 else 'NR'), (
                        'ims' if i % 8 == 0 else 'internet')
                    state = override or ('Connected' if i < 54 else 'Idle')
                elif i % 4 == 1:
                    rat, mode, apn = 'tn5gc', 'NR', 'internet'
                    state = override or ('Connected' if i < 54 else 'Idle')
                elif i % 4 == 2:
                    rat, mode, apn = 'lte', ('VoLTE' if i % 8 == 2 else 'UP'), (
                        'ims' if i % 8 == 2 else 'srsapn')
                    state = override or ('Connected' if i < 54 else 'Idle')
                else:
                    rat, mode, apn = 'iot', ('CP' if i % 2 == 0 else 'UP'), (
                        'iot.meter' if i % 3 else 'iot.alarm')
                    state = override or ('Connected' if i < 54 else 'Idle')
                up = int((1.4 + math.sin(now / 8 + i % 4) + .24 * math.sin(now + i)) * 125000 / (1 + i / 6))
                down = int((2.2 + math.cos(now / 6 + i % 3) + .6 * math.sin(now / 2 + i % 2)) * 125000 / (1 + i / 7))
                apn_counts[apn] = apn_counts.get(apn, 0) + 1
                ip = row[9]
                ipv6 = ''
                if ip == 'dynamic':
                    if apn == 'iot.meter':
                        ip = '172.17.0.{}'.format(meter_idx)
                        meter_idx += 1
                    elif apn == 'iot.alarm':
                        ip = '172.18.0.{}'.format(alarm_idx)
                        alarm_idx += 1
                    else:
                        while str(candidate) in leases:
                            candidate += 1
                        ip = str(candidate)
                        candidate += 1
                elif ':' in ip:
                    ipv6 = ip.split(',')[-1] if ',' in ip else ip
                    ip = ip.split(',')[0] if ',' in ip and '.' in ip.split(',')[0] else ''
                elif ',' in ip:
                    ip, ipv6 = ip.split(',', 1)
                if not ipv6:
                    ipv6 = 'fd00:7372:7365:7063::{:x}'.format(0x10 + i)
                pool = bases[8:] if rat in ('ntn5gc', 'tn5gc') else bases[:8]
                serving_base = pool[i % len(pool)][0]
                tac_val = int(pool[i % len(pool)][2])
                is_conn = (state == 'Connected')
                users.append([imsi, ip, state, serving_base if is_conn else '',
                              up if is_conn else 0, down if is_conn else 0])
                ue_meta[imsi] = dict(apn=apn, tac=tac_val, mode=mode, last_enb=serving_base,
                                     ipv6=ipv6, rat=rat)
            default_used = apn_counts.get('srsapn', 0) + apn_counts.get('internet', 0)
            apns = [
                dict(apn_id=1, apn='internet', cidr=str(self.db.net), gateway=str(self.db.gateway),
                     ipv6_prefix='fd00:7372:7365:7063::/64',
                     isolate_ues=False, capacity=self.db.capacity,
                     free=max(0, self.db.capacity - default_used), active_sessions=default_used),
                dict(apn_id=2, apn='ims', cidr='10.46.0.0/16', gateway='10.46.0.1',
                     ipv6_prefix='fd00:7372:7365:7066::/64',
                     isolate_ues=False, capacity=65533,
                     free=max(0, 65533 - apn_counts.get('ims', 0)), active_sessions=apn_counts.get('ims', 0)),
                dict(apn_id=3, apn='iot.meter', cidr='172.17.0.0/24', gateway='172.17.0.1',
                     ipv6_prefix='fd00:7372:7365:7064::/64',
                     isolate_ues=True, capacity=253,
                     free=max(0, 253 - apn_counts.get('iot.meter', 0)), active_sessions=apn_counts.get('iot.meter', 0)),
                dict(apn_id=4, apn='iot.alarm', cidr='172.18.0.0/24', gateway='172.18.0.1',
                     ipv6_prefix='fd00:7372:7365:7065::/64',
                     isolate_ues=False, capacity=253,
                     free=max(0, 253 - apn_counts.get('iot.alarm', 0)), active_sessions=apn_counts.get('iot.alarm', 0)),
            ]
            t = max(0, now - self.demo_epoch)
            metrics = dict(
                s1_setup_ok=8, ng_setup_ok=4, s1ap_overload_start_tx=0, s1ap_decode_errors=0,
                attach_requests=410 + t // 3, attach_accepts=406 + t // 3 - t // 120,
                s1_setup_fail=1 + t // 120, attach_completes=404 + t // 3 - t // 120,
                tau_requests=126 + t // 15, paging_sent=765 + t // 2, paging_failed=8 + t // 90,
                paging_stage1_enb=612 + t // 3, paging_stage2_tac=124 + t // 9,
                paging_stage3_talist=29 + t // 30, paging_coalesced=94 + t // 7,
                service_requests=930 + t, psm_granted=12, gtpc_echo_tx=500 + t // 3,
                gtpc_create_session_fail=1, gtpc_path_failures=0,
                spgw_dl_expired=12 + t // 12, spgw_sessions=len(users),
                spgw_dl_queued=t % 9, pool_available=32000 - t % 17, nas_timers=len(users) + t % 5,
                mme_worker_shards=4, spgw_worker_shards=4, hss_shards=16,
                apn_isolation_dropped=17 + t // 25, gtpu_invalid_dropped=3,
                hss_auth_reject=4 + t // 80, admin_force_detaches=len(self.demo_ue_overrides),
                tau_accepts=120 + t // 16, tau_unknown_guti=3 + t // 90, tau_rejects=2 + t // 100,
                sms_mo_rx=18 + t // 20, sms_mt_tx=16 + t // 22, sms_cp_ack_rx=30 + t // 18,
                imei_collected=70 + t // 40, ambr_ul_dropped=5 + t // 50, ambr_dl_dropped=7 + t // 45,
                scef_diameter_rx=0, scef_diameter_tx=0,
            )
            free_default = self.db.capacity - sum(
                1 for u in users if u[1] not in leases and u[1].startswith('172.16.')
            )
            return now * 1000, False, free_default, 0, users, bases, metrics, ue_meta, enb_meta, apns
        parsed = []
        for path in (self.snapshot, self.amf_snapshot):
            item = self._read_status_snapshot(path, now)
            if item:
                parsed.append(item)
        if not parsed:
            raise ValueError
        stamp = max(item[0] for item in parsed)
        overload = any(item[1] for item in parsed)
        free = min(item[2] for item in parsed)
        failures = max(item[3] for item in parsed)
        seen_users = {}
        apns_by_key = {}
        sum_metrics = ('spgw_sessions', 'admin_force_detaches')
        max_metrics = ('spgw_dl_expired',)
        for item in parsed:
            for k, v in item[6].items():
                if k in metrics and k in sum_metrics:
                    metrics[k] += v
                elif k in metrics and k in max_metrics:
                    metrics[k] = max(metrics[k], v)
                else:
                    metrics[k] = v
            for base in item[5]:
                if base[0] not in enb_meta:
                    bases.append(base)
                    enb_meta[base[0]] = item[8].get(base[0], {})
            for pool in item[9]:
                akey = str(pool.get('apn') or '').lower()
                if akey not in apns_by_key:
                    copied = dict(pool)
                    apns.append(copied)
                    apns_by_key[akey] = copied
                else:
                    existing = apns_by_key[akey]
                    existing['active_sessions'] = int(existing.get('active_sessions', 0)) + int(pool.get('active_sessions', 0))
                    cap = int(existing.get('capacity', 0))
                    if cap > 0:
                        existing['free'] = max(0, min(int(existing.get('free', cap)),
                                                      int(pool.get('free', cap)),
                                                      cap - existing['active_sessions']))
                    if not existing.get('ipv6_prefix') and pool.get('ipv6_prefix'):
                        existing['ipv6_prefix'] = pool['ipv6_prefix']
                    existing['isolate_ues'] = bool(existing.get('isolate_ues') or pool.get('isolate_ues'))
            for user in item[4]:
                prev = seen_users.get(user[0])
                if prev is None or (user[2] == 'Connected' and prev[2] != 'Connected'):
                    seen_users[user[0]] = user
                    if user[0] in item[7]:
                        ue_meta[user[0]] = item[7][user[0]]
        if len(parsed) > 1 and apns:
            default_pool = next((p for p in apns if p.get('apn_id') == 1), apns[0])
            if 'free' in default_pool:
                free = min(free, int(default_pool['free']))
        users = list(seen_users.values())
        return stamp, overload, free, failures, users, bases, metrics, ue_meta, enb_meta, apns

    def _read_status_snapshot(self, path, now):
        if path is None:
            return None
        try:
            if abs(now - path.stat().st_mtime) > 6:
                return None
        except OSError:
            return None
        users, bases = [], []
        ue_meta, enb_meta, apns = {}, {}, []
        metrics = {}
        with path.open(encoding='utf-8', errors='replace') as f:
            marker, stamp, overload, free, failures = f.readline().strip().split('\t')
            if marker != 'M':
                raise ValueError
            for line in f:
                parts = line.rstrip('\n').split('\t')
                tag, fields = parts[0], parts[1:]
                if not fields and re.fullmatch('[a-z0-9_]+=[0-9]{1,20}', tag):
                    name, value = tag.split('=')
                    metrics[name] = int(value)
                elif tag == 'B' and len(fields) in (4, 5):
                    bases.append(fields[:4])
                    tacs = [x for x in fields[4].split(',') if x] if len(fields) == 5 and fields[4] else (
                        [fields[2]] if fields[2] != '-1' else [])
                    enb_meta[fields[0]] = dict(tacs=tacs)
                elif tag == 'U' and len(fields) in (6, 9, 10, 11):
                    imsi, ip, state, base, up, down = fields[:6]
                    active_base = base if state == 'Connected' else ''
                    users.append([imsi, str(IPv4(int(ip))) if int(ip) else '', state, active_base, int(up), int(down)])
                    if len(fields) >= 9:
                        ipv6 = '' if len(fields) < 11 or fields[10] in ('', '-') else str(ipaddress.IPv6Address(fields[10]))
                        ue_meta[imsi] = dict(apn=fields[6], tac=int(fields[7] or '0'),
                                             mode=fields[8], last_enb=base,
                                             imei='' if len(fields) < 10 or fields[9] in ('', '-') else fields[9],
                                             ipv6=ipv6)
                    elif base:
                        ue_meta[imsi] = dict(apn='', tac=0, mode='UP', last_enb=base, imei='', ipv6='')
                elif tag == 'A' and len(fields) in (8, 9):
                    apns.append(dict(
                        apn_id=int(fields[0]), apn=fields[1], cidr=fields[2], gateway=fields[3],
                        isolate_ues=(fields[4] == '1'), capacity=int(fields[5]),
                        free=int(fields[6]), active_sessions=int(fields[7]),
                        ipv6_prefix='' if len(fields) < 9 or fields[8] in ('', '-') else fields[8]
                    ))
                else:
                    raise ValueError
        return int(stamp), overload == '1', int(free), int(failures), users, bases, metrics, ue_meta, enb_meta, apns

    def update(self, now):
        conditions = {}
        try:
            stamp, busy, free, failures, users, bases, metrics, ue_meta, enb_meta, apns = self.sample(now)
            annotate_ue_rats(ue_meta, getattr(self.db, 'core', None))
            if stamp == self.last:
                return
            delta, interval = self.performance(stamp, metrics)
            if busy:
                conditions['MME 进入过载保护'] = '严重'
            if not bases:
                conditions['无活动基站关联'] = '严重'
            live_default_cap = next((p['capacity'] for p in apns if p.get('apn_id') == 1 and p.get('capacity')), self.db.capacity)
            if free * 100 < live_default_cap * self.limits['free']:
                conditions['IPv4 可用地址低于 {}%'.format(self.limits['free'])] = '警告'
            if delta.get('s1_setup_fail', 0) >= self.limits['setup']:
                conditions['近一分钟接入建链失败达到阈值'] = '警告'
            if delta.get('spgw_dl_expired', 0) >= self.limits['expired']:
                conditions['近一分钟下行缓存过期达到阈值'] = '警告'
            if self.failures is not None and failures > self.failures:
                conditions['GTP-C 路径异常或对端重启'] = '严重'
            self.failures = failures
            if self.db.demo:
                conditions['LTE-Site-07 · S1 信令时延偏高'] = '警告'
                if now % 60 < 35:
                    conditions['gNB-Site-03 · 接入成功率下降'] = '警告'
        except (ValueError, OSError):
            conditions['核心网采集数据中断'] = '严重'
            stamp, free, users, bases = None, None, [], []
            ue_meta, enb_meta, apns = {}, {}, []
            busy, metrics, delta, interval = None, {}, {}, 0
            self.samples.clear()
            self.failures = None
        for name in set(self.active.keys()) - set(conditions.keys()):
            resolved = self.active.pop(name)
            resolved['end'] = now
            self.recovered.appendleft(resolved)
        for name, level in conditions.items():
            if name not in self.active:
                event = dict(id=secrets.token_hex(8), name=name, level=level, time=now, ack=False, end=None)
                self.active[name] = event
        elapsed = (stamp - self.last) / 1000 if stamp and self.last else 0
        current = {}
        for row in users:
            key = row[0]
            current[key] = row[4:]
            old = self.previous.get(key)
            if not self.db.demo:
                row[4:] = [max(0, int((v - old[i]) / elapsed)) if old and elapsed > 0 else None
                           for i, v in enumerate(row[4:])]
        self.previous, self.last = current, stamp
        totals = [sum((r[i] or 0) for r in users) if stamp and elapsed > 0 else None for i in (4, 5)]
        self.history.append([now, *totals])
        self.state = dict(users=users, bases=bases, ue_meta=ue_meta, enb_meta=enb_meta, apns=apns,
                          free=free, online=stamp is not None, time=now,
                          metrics=metrics, delta=delta, interval=interval, busy=busy, limits=self.limits.copy())
        if not self.db.demo and getattr(self.db, 'path', None) and stamp is not None:
            try:
                self.persist_runtime(now, users, bases, ue_meta, enb_meta)
            except (OSError, ValueError, sqlite3.Error):
                pass

    def persist_runtime(self, now, users, bases, ue_meta, enb_meta):
        need_migrate = getattr(self.db, '_migrated_path', None) != self.db.path
        conn = open_epc_db(self.db.path, migrate=need_migrate)
        try:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('UPDATE enbs SET online=0')
            conn.execute('UPDATE ue_status SET online=0')
            for base in bases:
                meta = enb_meta.get(str(base[0]), {}) or enb_meta.get(base[0], {})
                tac = base[2]
                raw_id = str(base[0])
                if raw_id.startswith('n') and raw_id[1:].isdigit():
                    enb_id = 1000000000 + int(raw_id[1:])
                elif raw_id.lstrip('-').isdigit():
                    enb_id = int(raw_id)
                else:
                    continue
                conn.execute(
                    'INSERT OR REPLACE INTO enbs(enb_id, name, assoc_id, tac, tacs, online, last_seen) '
                    'VALUES(?,?,?,?,?,1,?)',
                    (enb_id, base[3], int(base[1]),
                     int(tac) if str(tac).lstrip('-').isdigit() else None,
                     ','.join(str(item) for item in (meta.get('tacs') or [])), now))
            for user in users:
                meta = ue_meta.get(user[0], {})
                tac = meta.get('tac')
                conn.execute(
                    'INSERT OR REPLACE INTO ue_status(imsi, ipv4, state, enb_id, apn, tac, mode, online, last_seen) '
                    'VALUES(?,?,?,?,?,?,?,1,?)',
                    (user[0], user[1] or meta.get('ipv6') or '', user[2], str(user[3] or meta.get('last_enb') or ''),
                     meta.get('apn') or '', int(tac) if tac not in (None, '') else None,
                     meta.get('mode') or '', now))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        _chmod_private(self.db.path)

    def dashboard(self):
        self.db.refresh()
        return dict(**self.state, history=list(self.history), events=list(self.events),
                    demo=self.db.demo, locked=self.db.locked, admin_online=self.db.admin_online,
                    mme_online=self.db.mme_online, amf_online=self.db.amf_online,
                    count=len(self.db.rows), net=str(self.db.net), gateway=str(self.db.gateway),
                    capacity=self.db.capacity)


class Handler(BaseHTTPRequestHandler):
    def log_request(self, code='-', size='-'):
        if str(code).startswith(('4', '5')):
            self.log_message('HTTP %s', code)

    def reply(self, status, result, mime='application/json', cookie=None):
        body = result if isinstance(result, bytes) else json.dumps(result).encode()
        self.send_response(status)
        self.send_header('Content-Type', mime if mime.startswith('image/') else mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy',
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        if cookie is not None:
            flags = '; Path=/; HttpOnly; SameSite=Strict'
            if TLS_ENABLED:
                flags += '; Secure'
            self.send_header('Set-Cookie', 'epc=' + cookie + flags)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not client_ip_allowed(self.client_address[0]) or not host_allowed(self.headers.get('Host', '')):
            return self.reply(403, '仅允许本机或局域网地址访问')
        if self.path in ('/favicon.ico', '/assets/tienchu_logo.ico'):
            ico = ROOT / 'assets/tienchu_logo.ico'
            if not ico.is_file():
                return self.reply(404, '记录不存在')
            return self.reply(200, ico.read_bytes(), 'image/x-icon')
        if self.path == '/satellite.png':
            sat = ROOT / 'satellite.png'
            if not sat.is_file():
                return self.reply(404, '记录不存在')
            return self.reply(200, sat.read_bytes(), 'image/png')
        static = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
                  '/style.css': ('style.css', 'text/css')}
        if self.path in static:
            file, mime = static[self.path]
            return self.reply(200, (ROOT / file).read_bytes(), mime)
        self.api(None)

    def do_POST(self):
        if not client_ip_allowed(self.client_address[0]):
            return self.reply(403, '仅允许本机或局域网地址访问')
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384 or self.headers.get('X-EPC') != '1':
                raise ValueError
            data = json.loads(self.rfile.read(size).decode('utf-8'))
            if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
                raise ValueError
        except (ValueError, RecursionError):
            return self.reply(400, '请求格式无效')
        self.api(data)

    def api(self, data):
        if not host_allowed(self.headers.get('Host', '')):
            return self.reply(403, '仅允许本机或局域网地址访问')
        try:
            with lock:
                status, result, cookie = self.route(data)
        except UnicodeError:
            return self.reply(400, '字符编码错误')
        except ValueError as e:
            return self.reply(400, str(e))
        except (OSError, sqlite3.Error):
            return self.reply(503, '无法读写 HSS，请检查文件和权限')
        self.reply(status, result, cookie=cookie)

    def route(self, data):
        now = time.monotonic()
        for key in list(sessions):
            if sessions[key]['until'] <= now:
                del sessions[key]
        token = SimpleCookie(self.headers.get('Cookie', '')).get('epc')
        sid = token.value if token else ''
        path = self.path
        account = sessions.get(sid)
        if data is None and path == '/api/session':
            if not account:
                return 200, dict(demo=db.demo, signed=False), None
            row = users.get(account['user'])
            if not row or not row['enabled']:
                sessions.pop(sid, None)
                return 200, dict(demo=db.demo, signed=False), None
            account['role'] = row['role']
            return 200, dict(demo=db.demo, signed=True, user=row['name'], role=row['role'],
                             must_change=needs_password_change(row)), None
        if data is not None and path == '/api/login':
            ip_attempts = _get_ip_attempts(attempts, self.client_address[0], now)
            if len(ip_attempts) == 6 and now - ip_attempts[0] < 60:
                return 429, '尝试过多，请稍后再试', None
            row = users.authenticate(data.get('user', ''), data.get('password', ''))
            if not row:
                ip_attempts.append(now)
                monitor.record('登录', data.get('user', '') or '管理控制台', '失败')
                return 401, '账号或密码错误', None
            ip_attempts.clear()
            if isinstance(attempts, dict):
                attempts.pop(_normalize_client_ip_key(self.client_address[0]), None)
            sessions.pop(sid, None)
            sid = secrets.token_urlsafe(32)
            sessions[sid] = dict(user=row['name'], role=row['role'], until=now + 28800)
            monitor.record('登录', row['name'])
            return 200, dict(user=row['name'], role=row['role'], must_change=needs_password_change(row)), sid
        if not account:
            return 401, '请重新登录', None
        row = users.get(account['user'])
        if not row or not row['enabled']:
            sessions.pop(sid, None)
            return 401, '请重新登录', None
        account['role'] = row['role']
        admin = row['role'] == 'admin'
        if needs_password_change(row) and path not in ('/api/password', '/api/logout'):
            return 403, '请先修改默认密码', None
        if data is None:
            if path == '/api/state':
                return 200, monitor.dashboard(), None
            if path == '/api/audit':
                return 200, list(monitor.audit), None
            if path == '/api/subscribers':
                db.refresh()
                return 200, db.public(), None
            if path == '/api/config':
                if not db.demo:
                    db.core = read_core_config(db.path)
                return 200, db.core, None
            if path == '/api/users':
                if not admin:
                    return 403, '当前账号只有查看权限', None
                return 200, users.public(), None
            if path == '/api/sms':
                return 200, monitor.list_sms(), None
        elif path == '/api/logout':
            del sessions[sid]
            monitor.record('退出', row['name'])
            return 200, True, ''
        elif path == '/api/password':
            try:
                users.change_password(row['name'], data.get('old', ''), data.get('new', ''), data.get('confirm', ''))
            except ValueError:
                monitor.record('修改密码', row['name'], '失败')
                raise
            monitor.record('修改密码', row['name'])
            return 200, True, None
        elif not admin:
            return 403, '当前账号只有查看权限', None
        elif path == '/api/config':
            try:
                saved = db.save_core(data)
            except (ValueError, OSError):
                monitor.record('修改核心网配置', 'epc.db', '失败')
                raise
            monitor.record('修改核心网配置', 'epc.db')
            return 200, saved, None
        elif path == '/api/restart':
            try:
                result = coreproc.restart()
                db._active_admin_url = ''
                db.reload_admin_url()
                db.probe_admin()
            except (ValueError, OSError):
                monitor.record('重启核心网', 'srsepc_ciot', '失败')
                raise
            monitor.record('重启核心网', result.get('pid') or 'srsepc_ciot')
            return 200, result, None
        elif path == '/api/users':
            action = data.get('action', '')
            target = data.get('user', '')
            labels = {'add': '注册登录用户', 'edit': '修改登录用户', 'delete': '删除登录用户',
                      'toggle': '启停登录用户', 'password': '重置登录密码'}
            try:
                if action == 'add':
                    saved = users.add(target, data.get('password', ''), data.get('role', 'viewer'))
                elif action == 'edit':
                    saved = users.update(target, row['name'], role=data.get('role'))
                elif action == 'toggle':
                    current = users.get(target)
                    if not current:
                        raise ValueError('账号不存在')
                    saved = users.update(target, row['name'], enabled='0' if current['enabled'] else '1')
                elif action == 'password':
                    saved = users.update(target, row['name'], password=data.get('password', ''))
                    for key, sess in list(sessions.items()):
                        if sess['user'] == target and key != sid:
                            del sessions[key]
                elif action == 'delete':
                    saved = users.delete(target, row['name'])
                    for key, sess in list(sessions.items()):
                        if sess['user'] == target:
                            del sessions[key]
                else:
                    raise ValueError('用户操作无效')
            except ValueError:
                monitor.record(labels.get(action, '管理登录用户'), target or '无效账号', '失败')
                raise
            monitor.record(labels.get(action, '管理登录用户'), target)
            return 200, saved, None
        elif path == '/api/limits':
            monitor.configure(data)
            return 200, monitor.limits, None
        elif path == '/api/subscribers':
            action = {'add': '新增签约', 'edit': '编辑签约', 'delete': '删除签约',
                      'toggle': '启停签约'}.get(data.get('action'), '修改签约')
            target = data.get('imsi', '')
            try:
                db.change(data)
            except (ValueError, OSError):
                monitor.record(action, target if re.fullmatch('[0-9]{15}', target) else '无效 IMSI', '失败')
                raise
            monitor.record(action, target)
            return 200, True, None
        elif path == '/api/sms':
            target = data.get('imsi', '')
            try:
                monitor.send_sms(data)
            except (ValueError, OSError):
                monitor.record('下发短信', target if re.fullmatch('[0-9]{15}', target) else '无效 IMSI', '失败')
                raise
            monitor.record('下发短信', target)
            return 200, True, None
        elif path == '/api/ue_action':
            action_label = {
                'detach': '强制下线 UE',
                'release_s1': '释放 S1 连接',
                'page': '主动寻呼 UE',
                'disable_and_detach': '封禁并踢下线',
            }.get(data.get('action'), '在线控制')
            target = data.get('imsi', '')
            try:
                monitor.ue_action(data)
            except (ValueError, OSError):
                monitor.record(action_label, target if re.fullmatch('[0-9]{15}', target) else '无效 IMSI', '失败')
                raise
            monitor.record(action_label, target)
            return 200, True, None
        elif path == '/api/ack':
            for event in monitor.events:
                if event['id'] == data.get('id'):
                    event['ack'] = True
                    monitor.record('确认告警', event['name'])
                    return 200, True, None
        return 404, '记录不存在', None


def poll():
    while True:
        time.sleep(1)
        with lock:
            monitor.update(int(time.time()))


MAX_ATTEMPT_IPS = 1024


def _normalize_client_ip_key(addr_str):
    raw = (addr_str or '').strip()
    if raw.startswith('[') and raw.endswith(']'):
        raw = raw[1:-1]
    if '%' in raw:
        raw = raw.split('%', 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
        if getattr(addr, 'ipv4_mapped', None):
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        return raw


def _get_ip_attempts(store, addr_str, now):
    if not isinstance(store, dict):
        return store
    key = _normalize_client_ip_key(addr_str)
    if key in store:
        return store[key]
    if len(store) >= MAX_ATTEMPT_IPS:
        for k in list(store):
            dq = store[k]
            if not dq or now - dq[-1] >= 60:
                del store[k]
        while len(store) >= MAX_ATTEMPT_IPS:
            del store[next(iter(store))]
    dq = deque(maxlen=6)
    store[key] = dq
    return dq


def client_ip_allowed(addr_str):
    raw = (addr_str or '').strip()
    if not raw:
        return False
    if raw.startswith('[') and raw.endswith(']'):
        raw = raw[1:-1]
    if '%' in raw:
        raw = raw.split('%', 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if getattr(addr, 'ipv4_mapped', None):
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return False
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def host_allowed(host_header):
    raw = (host_header or '').strip()
    if not raw:
        return False
    if raw.startswith('['):
        end = raw.find(']')
        if end < 0:
            return False
        host = raw[1:end]
    elif raw.count(':') == 1:
        host = raw.split(':', 1)[0]
    else:
        host = raw
    host = host.strip().lower()
    if not host:
        return False
    if '%' in host:
        host = host.split('%', 1)[0]
    if host in ('localhost', socket.gethostname().lower()):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if getattr(addr, 'ipv4_mapped', None):
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return False
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local)


def ensure_tls_files(cert, key, demo=False):
    if cert and key:
        cert_path, key_path = Path(cert), Path(key)
    elif demo:
        folder = Path(tempfile.gettempdir()) / 'srsepc-web-demo'
        folder.mkdir(parents=True, exist_ok=True)
        cert_path, key_path = folder / 'web.crt', folder / 'web.key'
    else:
        folder = ROOT.parent / 'data'
        folder.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(folder), 0o700)
        except OSError:
            pass
        cert_path, key_path = folder / 'web.crt', folder / 'web.key'
    if cert_path.is_file() and key_path.is_file() and not cert_path.is_symlink() and not key_path.is_symlink():
        _chmod_private(key_path)
        return cert_path, key_path
    cmd = [
        'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days', '3650', '-nodes',
        '-keyout', str(key_path), '-out', str(cert_path), '-subj', '/CN=iot-epc',
    ]
    try:
        subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        raise ValueError('无法生成 HTTPS 证书，请安装 openssl')
    _chmod_private(key_path)
    _chmod_private(cert_path)
    return cert_path, key_path


def lan_address():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(('1.1.1.1', 80))
        addr = sock.getsockname()[0]
        if addr and not addr.startswith('127.'):
            return addr
    except OSError:
        pass
    finally:
        sock.close()
    return '0.0.0.0'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--demo', action='store_true')
    group.add_argument('--db')
    parser.add_argument('--port', type=int, default=5000)
    parser.add_argument('--bind', default='0.0.0.0')
    parser.add_argument('--template')
    parser.add_argument('--tls', action='store_true')
    parser.add_argument('--cert')
    parser.add_argument('--key')
    args = parser.parse_args()
    if not args.demo and not os.environ.get('NTN_TEMPLATE'):
        default_tpl = Path(args.template) if args.template else (ROOT.parent / 'configs' / 'ntn' / 'spaceborne-leo.yaml')
        if default_tpl.is_file():
            os.environ['NTN_TEMPLATE'] = str(default_tpl)
    db = Database(args.db)
    if args.demo:
        snapshot = None
    else:
        default_snap = os.path.join(os.environ.get('XDG_RUNTIME_DIR') or tempfile.gettempdir(), 'srsepc', 'status.tsv')
        snapshot = Path(os.environ.setdefault('EPC_WEB_SNAPSHOT', default_snap))
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        os.environ.setdefault('AMF_WEB_SNAPSHOT', str(snapshot.parent / 'status-amf.tsv'))
        os.environ.setdefault('AMF_ADMIN_URL', 'http://127.0.0.1:9092')
    users = UserStore(None if args.demo else db.path, demo=args.demo)
    coreproc = CoreProcess(demo=args.demo, db_path=args.db)
    lock, sessions, attempts = threading.Lock(), {}, {}
    monitor = Monitor(db, snapshot)
    monitor.update(int(time.time()))
    server = ConsoleHTTPServer(args.bind, args.port, Handler)
    scheme = 'http'
    if args.tls:
        cert, key = ensure_tls_files(args.cert, args.key, demo=args.demo)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        server.enable_tls(context)
        TLS_ENABLED = True
        scheme = 'https'
    threading.Thread(target=poll, daemon=True).start()
    shown = lan_address() if args.bind in ('0.0.0.0', '::') else args.bind
    if ':' in shown and not shown.startswith('['):
        shown = '[' + shown + ']'
    print('{}://{}:{}'.format(scheme, shown, args.port), flush=True)
    server.serve_forever()
