import contextlib
import hashlib
import http.client
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from unittest.mock import patch

import server


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.db = server.Database()
        self.data = dict(name='仪表-01', imsi='001010123456789', auth='mil', key='1' * 32,
                         op_type='opc', op='2' * 32, amf='8000', sqn='000000000111',
                         qci='7', ip='172.16.1.1', action='add')

    def test_provision(self):
        db, data = self.db, self.data
        db.change(data)
        self.assertFalse(server.SECRET.intersection(db.public()[-1]))
        for extra in [{}, {'imsi': '001010123456780'}, {'ip': '172.16.0.1', 'action': 'edit'},
                      {'ip': '172.17.0.1', 'action': 'edit'}, {'name': 'a,b', 'action': 'edit'},
                      {'action': 'edit', 'op_type': 'op', 'op': ''}]:
            with self.assertRaises(ValueError):
                merged = dict(data)
                merged.update(extra)
                db.change(merged)
        db.change(dict(data, action='edit', key='', op='', sqn='0' * 12, ip='dynamic'))
        db.change(dict(data, action='edit', ip='fd00:7372:7365:7063::20'))
        self.assertEqual(db.rows[data['imsi']][9], 'fd00:7372:7365:7063::20')
        db.change(dict(data, action='edit', ip='172.16.1.1,fd00:7372:7365:7063::20'))
        self.assertEqual(db.rows[data['imsi']][9], '172.16.1.1,fd00:7372:7365:7063::20')
        row = db.rows[data['imsi']]
        self.assertEqual([row[i] for i in (3, 5, 7, 9)],
                         [data['key'], data['op'], data['sqn'], '172.16.1.1,fd00:7372:7365:7063::20'])
        db.change(dict(data, action='delete'))
        self.assertNotIn(data['imsi'], db.rows)

    def test_csv_roundtrip(self):
        self.data['imsi'] = '001010123456777'
        with tempfile.TemporaryDirectory() as folder:
            db = self.db
            db.demo = False
            db.path = Path(folder) / 'epc.db'
            conn = server.open_epc_db(db.path)
            try:
                server.import_subscribers_csv(conn, server.ntn_side_file('user_db.csv.example'))
            finally:
                conn.close()
            with patch.object(server, 'exclusive', lambda _: server.nullcontext()):
                db.change(self.data)
                db.refresh()
                self.assertEqual(len(db.rows), 3)
                self.assertEqual(db.rows[self.data['imsi']][7], self.data['sqn'])
                self.assertTrue(db.path.is_file())
                raw = db.path.read_bytes()
                self.assertNotIn(b'00112233445566778899aabbccddeeff', raw)
                self.assertNotIn(self.data['key'].encode('ascii'), raw)
                self.assertTrue((Path(str(db.path) + '.key')).is_file())
                # Extended 14-column HSS policy roundtrip
                ext_data = dict(self.data, imsi='001010123456778', ip='dynamic',
                                allowed_apns='iot.meter;iot.alarm', allowed_tacs='7;8',
                                ambr='64:128', enabled='1')
                db.change(ext_data)
                db.signature = None
                db.read()
                self.assertEqual(db.rows['001010123456778'][10:14], ['iot.meter;iot.alarm', '7;8', '64:128', '1'])
                db.change(dict(action='toggle', imsi='001010123456778'))
                db.signature = None
                db.read()
                self.assertEqual(db.rows['001010123456778'][13], '0')

    @unittest.skipUnless(os.name == 'posix', 'Linux flock')
    def test_hss_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'users.csv'
            with server.exclusive(path), self.assertRaises(ValueError), server.exclusive(path):
                pass

    def test_snapshot(self):
        self.db.demo = False
        now = int(time.time())
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / 'sample'
            self.db.path = Path(folder) / 'epc.db'
            m = server.Monitor(self.db, file)
            m.update(now)
            self.assertFalse(m.state['online'])
            for i in (1, 2):
                file.write_text('M\t{}\t0\t20000\t0\nB\t75\t3\t1\tNorth\n'
                                'U\t001010123456789\t2886729730\tConnected\t75\t{}\t{}\n'.format(i * 1000, i * 100, i * 300))
                m.update(now + i)
            self.assertEqual(m.state['users'][0][1:], ['172.16.0.2', 'Connected', '75', 100, 300])
            self.assertTrue(m.events[0]['end'])
            # Enriched Multi-TAC / Multi-APN snapshot format
            file.write_text(
                'M\t3000\t0\t19999\t0\nmme_worker_shards=4\nspgw_worker_shards=4\nhss_shards=16\n'
                'B\t75\t3\t7\tNorth\t7,8,9\n'
                'U\t001010123456789\t2886795266\tConnected\t75\t400\t900\tiot.meter\t8\tCP\n'
                'A\t2\tiot.meter\t172.17.0.0/24\t172.17.0.1\t1\t253\t252\t1\n'
            )
            m.update(now + 3)
            self.assertEqual(m.state['enb_meta']['75']['tacs'], ['7', '8', '9'])
            self.assertEqual(m.state['ue_meta']['001010123456789']['apn'], 'iot.meter')
            self.assertEqual(m.state['ue_meta']['001010123456789']['tac'], 8)
            self.assertEqual(m.state['ue_meta']['001010123456789']['mode'], 'CP')
            self.assertEqual(m.state['apns'][0]['apn'], 'iot.meter')
            self.assertTrue(m.state['apns'][0]['isolate_ues'])
            file.write_text(
                'M\t4000\t0\t19999\t0\n'
                'B\t75\t3\t7\tNorth\t7,8,9\n'
                'U\t001010123456789\t0\tConnected\t75\t400\t900\tiot.meter\t8\tCP\t-\tfd00:7372:7365:7063::20\n'
                'A\t2\tiot.meter\t172.17.0.0/24\t172.17.0.1\t1\t253\t252\t1\tfd00:7372:7365:7064::/64\n'
            )
            m.update(now + 4)
            self.assertEqual(m.state['users'][0][1], '')
            self.assertEqual(m.state['ue_meta']['001010123456789']['ipv6'], 'fd00:7372:7365:7063::20')
            self.assertEqual(m.state['apns'][0]['ipv6_prefix'], 'fd00:7372:7365:7064::/64')
            conn = server.open_epc_db(self.db.path)
            try:
                enb = conn.execute('SELECT name, online FROM enbs WHERE enb_id=75').fetchone()
                ue = conn.execute('SELECT apn, mode, online FROM ue_status WHERE imsi=?',
                                  ('001010123456789',)).fetchone()
                self.assertEqual((enb['name'], enb['online']), ('North', 1))
                self.assertEqual((ue['apn'], ue['mode'], ue['online']), ('iot.meter', 'CP', 1))
            finally:
                conn.close()
            m.update(now + 20)
            self.assertFalse(m.state['online'])
            self.assertFalse(m.state['users'])

    def test_long_alarm(self):
        m = server.Monitor(self.db)
        for i in range(205):
            m.update(60 * i)
            m.update(60 * i + 45)
        self.assertEqual(len(m.recovered), 200)
        self.assertIsNone(m.events[0]['end'])

    def test_performance_and_thresholds(self):
        self.db.demo = False
        now = int(time.time())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'monitor.tsv'
            m = server.Monitor(self.db, path)
            m.configure(dict(free='15', setup='2', expired='5'))

            def sample(stamp, failures, expired, free=16000):
                path.write_text('M\t{}\t0\t{}\t0\ns1_setup_fail={}\n'
                                'spgw_dl_expired={}\nB\t75\t3\t1\tNorth\n'.format(stamp, free, failures, expired))
                m.update(now)

            sample(1000, 40, 5)
            self.assertFalse(m.active)
            sample(31000, 42, 10, 3000)
            self.assertEqual(m.state['delta']['s1_setup_fail'], 2)
            self.assertEqual(m.state['interval'], 30)
            self.assertEqual(len(m.active), 3)
            sample(92000, 42, 10)
            self.assertFalse(m.active)
            self.assertEqual(len(m.recovered), 3)
            sample(100, 0, 1)
            self.assertEqual(m.state['delta'], {})

    def test_users_persist(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'epc.db'
            store = server.UserStore(path)
            self.assertTrue(store.authenticate('admin', 'admin'))
            store.change_password('admin', 'admin', 'secret1', 'secret1')
            store.add('viewer1', 'viewer1', 'viewer')
            again = server.UserStore(path)
            self.assertIsNone(again.authenticate('admin', 'admin'))
            self.assertTrue(again.authenticate('admin', 'secret1'))
            self.assertEqual(again.get('viewer1')['role'], 'viewer')
            self.assertNotIn(b'secret1', path.read_bytes())

    def test_session(self):
        class Quiet(server.Handler):
            def log_message(self, *args):
                pass

        httpd = server.ThreadingHTTPServer(('127.0.0.1', 0), Quiet)
        store = server.UserStore(demo=True)
        with patch.multiple(server, create=True, db=self.db, monitor=server.Monitor(self.db),
                            users=store, coreproc=server.CoreProcess(demo=True),
                            sessions={}, attempts=deque(maxlen=6),
                            lock=threading.Lock()):
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            headers = {'X-EPC': '1'}

            def call(path, expected, data=None):
                conn = http.client.HTTPConnection(*httpd.server_address, timeout=3)
                try:
                    conn.request('POST' if data is not None else 'GET', '/api/' + path,
                                 json.dumps(data) if data is not None else None, headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, expected)
                    if response.getheader('Set-Cookie') and path == 'login':
                        headers['Cookie'] = response.getheader('Set-Cookie').split(';')[0]
                    return json.loads(response.read().decode('utf-8'))
                finally:
                    conn.close()

            try:
                call('state', 401)
                call('audit', 401)
                call('limits', 401, {})
                call('login', 401, dict(user='admin', password='wrong'))
                login = call('login', 200, dict(user='admin', password='admin'))
                self.assertTrue(login['must_change'])
                call('state', 403)
                call('password', 400, dict(old='admin', new='admin', confirm='admin'))
                call('password', 200, dict(old='admin', new='admin2', confirm='admin2'))
                call('users', 200, dict(action='add', user='viewer1', password='viewer1', role='viewer'))
                core = call('config', 200)
                self.assertEqual(core['mme_bind_addr'], '127.0.1.100')
                self.assertEqual(core['psm_enable'], 'false')
                self.assertEqual(core['edrx_enable'], 'false')
                self.assertEqual(core['scef_transport'], 'udp')
                self.assertEqual(core['ntn_orbit'], 'none')
                saved_iot = call('config', 200, dict(core, psm_enable='true', edrx_enable='true',
                                                     ntn_enabled='true', ntn_orbit='leo',
                                                     splmn_rate_ctrl_ul='10'))
                self.assertEqual(saved_iot['psm_enable'], 'true')
                self.assertEqual(saved_iot['ntn_orbit'], 'leo')
                call('config', 400, dict(core, ntn_enabled='true', ntn_orbit='none'))
                bad = dict(core, mme_bind_addr='not-an-ip')
                call('config', 400, bad)
                saved = call('config', 200, dict(core, mme_bind_addr='192.168.1.250', gtpu_bind_addr='192.168.1.250'))
                self.assertEqual(saved['mme_bind_addr'], '192.168.1.250')
                self.assertEqual(call('config', 200)['gtpu_bind_addr'], '192.168.1.250')
                saved6 = call('config', 200, dict(core, mme_bind_addr='fd00:7372:7365:7063::1',
                                                  gtpu_bind_addr='fd00:7372:7365:7063::1'))
                self.assertEqual(saved6['mme_bind_addr'], 'fd00:7372:7365:7063::1')
                call('subscribers', 200, self.data)
                call('subscribers', 400, self.data)
                call('limits', 400, dict(free='100', setup='1', expired='10'))
                call('limits', 200, dict(free='20', setup='1', expired='10'))
                logs = call('audit', 200)
                self.assertEqual(logs[0]['action'], '调整阈值')
                self.assertEqual(logs[1]['result'], '失败')
                for key in ['key', 'op', 'sqn']:
                    self.assertNotIn(self.data[key], json.dumps(logs))
                self.assertEqual(len(call('subscribers', 200)), 129)
                st = call('state', 200)
                event = st['events'][0]
                call('ack', 200, dict(id=event['id']))
                self.assertTrue(call('state', 200)['events'][0]['ack'])
                # Online UE control actions in demo mode
                conn_imsi = next(u[0] for u in st['users'] if u[2] == 'Connected')
                call('ue_action', 200, dict(action='release_s1', imsi=conn_imsi))
                call('ue_action', 200, dict(action='page', imsi=conn_imsi))
                call('ue_action', 200, dict(action='detach', imsi=conn_imsi))
                st2 = call('state', 200)
                self.assertNotIn(conn_imsi, [u[0] for u in st2['users']])
                sms = call('sms', 200)
                self.assertGreaterEqual(len(sms), 2)
                self.assertEqual(sms[0]['text'], 'network ping')
                call('sms', 400, dict(imsi='123', text='bad'))
                call('sms', 200, dict(imsi=conn_imsi, text='hello ue'))
                sent = call('sms', 200)
                self.assertEqual(sent[0]['text'], 'hello ue')
                self.assertEqual(sent[0]['to_imsi'], conn_imsi)
                call('restart', 200, {})
                call('logout', 200, {})
                call('login', 200, dict(user='admin', password='admin2'))
                call('logout', 200, {})
                call('login', 200, dict(user='viewer1', password='viewer1'))
                call('config', 200)
                call('config', 403, dict(core, mme_bind_addr='192.168.1.250', gtpu_bind_addr='192.168.1.250'))
                call('restart', 403, {})
                call('users', 403)
                call('sms', 200)
                call('sms', 403, dict(imsi=self.data['imsi'], text='viewer'))
                call('subscribers', 403, self.data)
                call('logout', 200, {})
                call('subscribers', 401)
            finally:
                httpd.shutdown()
                thread.join()
                httpd.server_close()

    def test_ipv6_console_access(self):
        self.assertTrue(server.host_allowed('127.0.0.1:5000'))
        self.assertTrue(server.host_allowed('[::1]:5000'))
        self.assertTrue(server.host_allowed('[fd00:7372:7365:7063::1]:5000'))
        self.assertFalse(server.host_allowed('[2001:4860:4860::8888]:5000'))
        self.assertFalse(server.host_allowed('8.8.8.8:5000'))
        db = server.Database()
        mon = server.Monitor(db)
        mon.update(int(time.time()))
        self.assertTrue(mon.state['ue_meta'][mon.state['users'][0][0]]['ipv6'].startswith('fd00:'))
        self.assertTrue(mon.state['apns'][0]['ipv6_prefix'].startswith('fd00:'))

    def test_core_settings_db(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'epc.db'
            server.init_runtime_db(path)
            core = server.read_core_config(path)
            self.assertEqual(core['mme_bind_addr'], '127.0.1.100')
            self.assertEqual(core['metrics_port'], '9091')
            saved = dict(core, mme_bind_addr='192.168.1.250', gtpu_bind_addr='192.168.1.250',
                         psm_enable='true')
            server.write_core_config(path, server.validate_core_config(saved))
            again = server.read_core_config(path)
            self.assertEqual(again['mme_bind_addr'], '192.168.1.250')
            self.assertEqual(again['psm_enable'], 'true')
            conn = server.open_epc_db(path)
            try:
                row = conn.execute("SELECT value FROM core_settings WHERE key='mme.mme_bind_addr'").fetchone()
                self.assertEqual(row['value'], '192.168.1.250')
                port = conn.execute("SELECT value FROM core_settings WHERE key='metrics.port'").fetchone()
                self.assertEqual(port['value'], '9091')
            finally:
                conn.close()

    def test_https_handshake_not_block_accept(self):
        import ssl
        cert_dir = Path(tempfile.mkdtemp())
        cert = cert_dir / 'web.crt'
        key = cert_dir / 'web.key'
        try:
            subprocess.check_call(
                ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days', '1', '-nodes',
                 '-keyout', str(key), '-out', str(cert), '-subj', '/CN=iot-epc'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest('openssl unavailable')

        class Quiet(server.Handler):
            def log_message(self, *args):
                pass

        httpd = server.ConsoleHTTPServer('127.0.0.1', 0, Quiet)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        httpd.enable_tls(context)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        host, port = httpd.server_address
        try:
            hung = socket.create_connection((host, port), timeout=2)
            try:
                conn = http.client.HTTPSConnection(host, port, timeout=3, context=ssl._create_unverified_context())
                conn.request('GET', '/')
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertIn(b'html', response.read().lower())
                conn.close()
            finally:
                hung.close()
            plain = http.client.HTTPConnection(host, port, timeout=3)
            plain.request('GET', '/')
            redirected = plain.getresponse()
            self.assertEqual(redirected.status, 301)
            self.assertTrue(redirected.getheader('Location').startswith('https://'))
            plain.close()
        finally:
            httpd.shutdown()
            thread.join()
            httpd.server_close()

    def test_https_handshake_reject_is_quiet(self):
        import io
        import ssl
        cert_dir = Path(tempfile.mkdtemp())
        cert = cert_dir / 'web.crt'
        key = cert_dir / 'web.key'
        try:
            subprocess.check_call(
                ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days', '1', '-nodes',
                 '-keyout', str(key), '-out', str(cert), '-subj', '/CN=iot-epc'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest('openssl unavailable')

        class Quiet(server.Handler):
            def log_message(self, *args):
                pass

        httpd = server.ConsoleHTTPServer('127.0.0.1', 0, Quiet)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        httpd.enable_tls(context)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        host, port = httpd.server_address
        captured = io.StringIO()
        try:
            with patch('sys.stderr', captured):
                rejecting = ssl.create_default_context()
                try:
                    conn = http.client.HTTPSConnection(host, port, timeout=3, context=rejecting)
                    conn.request('GET', '/')
                    conn.getresponse()
                    conn.close()
                except ssl.SSLError:
                    pass
                time.sleep(0.2)
            logged = captured.getvalue()
            self.assertNotIn('CERTIFICATE', logged)
            self.assertNotIn('Exception happened', logged)
            self.assertNotIn('Traceback', logged)
        finally:
            httpd.shutdown()
            thread.join()
            httpd.server_close()

    def test_secretbox_roundtrip(self):
        import secretbox
        master = b'\x11' * 32
        blob = secretbox.encrypt_secret(master, '00112233445566778899aabbccddeeff')
        self.assertTrue(blob.startswith('enc1:'))
        plain, encrypted = secretbox.decrypt_secret(master, blob)
        self.assertTrue(encrypted)
        self.assertEqual(plain, '00112233445566778899aabbccddeeff')
        self.assertEqual(secretbox.aes256_encrypt_block(
            bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
            bytes.fromhex('00112233445566778899aabbccddeeff')).hex(),
            '8ea2b7ca516745bfeafc49904b496089')

    def test_regressions_validation_and_apn_ipv6(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'epc.db'
            server.init_runtime_db(path)
            core = server.read_core_config(path)

            # 1) Decimal TAC / MME Code / MME Group normalize to 0x hex so C++ and Web agree
            norm = server.validate_core_config(dict(core, mme_code='26', mme_group='2', tac='301'))
            self.assertEqual((norm['mme_code'], norm['mme_group'], norm['tac']), ('0x1a', '0x0002', '0x012d'))

            # 2) Invalid SGi gateway/pool (overflowing /8 broadcast) is rejected BEFORE writing to SQLite
            db = server.Database()
            db.demo = False
            db.path = path
            with self.assertRaises(ValueError):
                db.save_core(dict(core, sgi_if_addr='172.255.255.250'))
            self.assertEqual(server.read_core_config(path)['sgi_if_addr'], core['sgi_if_addr'])

            # 3) apn_profiles with IPv6 /64 prefix (with and without /64 and ipv6= key) and static IPv6 validation
            valid_profiles = (
                'iot.meter:172.17.0.0/24:fd00:7372:7365:7064:::isolate_ues=1;'
                'iot.alarm:172.18.0.0/24:ipv6=fd00:7372:7365:7065::/64:isolate_ues=0'
            )
            saved = db.save_core(dict(core, apn_profiles=valid_profiles, metrics_port='0', metrics_bind_addr='127.0.0.2'))
            self.assertEqual(len(db.apn_profiles), 2)
            self.assertEqual(db.apn_profiles[0]['ipv6_prefix'], 'fd00:7372:7365:7064::/64')
            self.assertTrue(db.apn_profiles[0]['isolate_ues'])
            self.assertEqual(db.apn_profiles[1]['ipv6_prefix'], 'fd00:7372:7365:7065::/64')
            self.assertFalse(db.apn_profiles[1]['isolate_ues'])
            # Static IPv6 inside custom APN's IPv6 prefix must be accepted
            self.assertEqual(db._parse_static_alloc('fd00:7372:7365:7064::25'), 'fd00:7372:7365:7064::25')
            # Overlapping APN IPv4 subnet or malformed profile must be rejected
            with self.assertRaises(ValueError):
                server.validate_core_config(dict(saved, apn_profiles='dup:172.17.0.0/24;dup:172.19.0.0/24'))
            with self.assertRaises(ValueError):
                server.validate_core_config(dict(saved, apn_profiles='bad:172.16.1.0/24'))

            # 4) init_runtime_db must NOT overwrite user-configured metrics.port=0 or metrics.bind_addr
            server.init_runtime_db(path)
            reloaded = server.read_core_config(path)
            self.assertEqual(reloaded['metrics_port'], '0')
            self.assertEqual(reloaded['metrics_bind_addr'], '127.0.0.2')

            # 5) INI parser preserves semicolon-separated lists containing spaces
            ini_file = Path(folder) / 'epc.conf'
            ini_file.write_text('[mme]\ntac_list = 7; 8; 9 # comment\n', encoding='utf-8')
            parsed_ini = server.parse_ini_settings(ini_file)
            self.assertEqual(parsed_ini['mme.tac_list'], '7; 8; 9')

            # 6) Non-IP UE throughput calculation & Idle UE last_enb handling
            snap = Path(folder) / 'status.tsv'
            mon = server.Monitor(db, snap)
            now = int(time.time())
            snap.write_text(
                'M\t1000\t0\t32000\t0\nB\t75\t3\t7\tNorth\t7\n'
                'U\t001010123456789\t0\tIdle\t75\t100\t200\tiot.nidd\t7\tNon-IP\t-\t-\n',
                encoding='utf-8'
            )
            mon.update(now)
            self.assertEqual(mon.state['users'][0][3], '')
            self.assertEqual(mon.state['ue_meta']['001010123456789']['last_enb'], '75')
            snap.write_text(
                'M\t3000\t0\t32000\t0\nB\t75\t3\t7\tNorth\t7\n'
                'U\t001010123456789\t0\tConnected\t75\t500\t800\tiot.nidd\t7\tNon-IP\t-\t-\n',
                encoding='utf-8'
            )
            mon.update(now + 2)
            self.assertEqual(mon.state['users'][0][3:], ['75', 200, 300])

    def test_demo_subscriber_model_extras_roundtrip(self):
        data = dict(
            self.data,
            extra_slices='2|aabbcc',
            sessions='1||internet|8|8|256|512',
            pcc_rules='1||internet|allow-web|8|10|permit out ip from any to assigned',
            ifc='10|sip:as.ims.example:6060|0|INVITE')
        self.db.change(data)
        pub = [p for p in self.db.public() if p['imsi'] == data['imsi']][0]
        self.assertEqual(pub['extra_slices'], '2|aabbcc')
        self.assertIn('internet|8|8|256|512', pub['sessions'])
        self.assertIn('allow-web', pub['pcc_rules'])
        self.assertIn('INVITE', pub['ifc'])
        self.db.change(dict(data, action='edit', key='', op='', name='仪表-02'))
        pub = [p for p in self.db.public() if p['imsi'] == data['imsi']][0]
        self.assertEqual(pub['extra_slices'], '2|aabbcc')
        with self.assertRaises(ValueError):
            self.db.change(dict(data, action='edit', key='', op='', extra_slices='bad'))

    def test_open5gs_ntn_ims_and_5g_columns_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'epc.db'
            db = server.Database()
            db.demo = False
            db.path = path
            with patch.object(server, 'exclusive', lambda _: server.nullcontext()):
                sub = dict(
                    self.data,
                    imsi='901700000000001',
                    ip='dynamic',
                    allowed_apns='ims;internet;iot',
                    allowed_tacs='7;301;302',
                    ambr='512:1024',
                    msisdn='8613900000001',
                    slice_sst='1',
                    slice_sd='010203',
                )
                db.change(sub)
                # Subsequent legacy 14-column edit must preserve msisdn & 5G slice columns
                db.change(dict(sub, action='edit', key='', op='', ambr='1024:2048'))
                db.signature = None
                db.read()
                pub = [p for p in db.public() if p['imsi'] == '901700000000001'][0]
                self.assertEqual(pub['msisdn'], '8613900000001')
                self.assertEqual(pub['slice_sst'], '1')
                self.assertEqual(pub['slice_sd'], '010203')
                self.assertEqual(pub['ambr'], '1024:2048')
                conn = server.open_epc_db(path)
                try:
                    conn.execute(
                        "UPDATE subscribers SET imeisv=?, mme_host=?, mme_realm=?, purge_flag=? "
                        "WHERE imsi=?",
                        ('1234567890123456', 'mme.local', 'epc.local', 1, '901700000000001'))
                    conn.commit()
                finally:
                    conn.close()
                db.change(dict(sub, action='edit', key='', op='', name='LEO-Phone-keep'))
                conn = server.open_epc_db(path)
                try:
                    row = conn.execute(
                        'SELECT imeisv,mme_host,mme_realm,purge_flag FROM subscribers WHERE imsi=?',
                        ('901700000000001',)).fetchone()
                finally:
                    conn.close()
                self.assertEqual(tuple(row), ('1234567890123456', 'mme.local', 'epc.local', 1))
                db.change(dict(
                    sub, action='edit', key='', op='',
                    extra_slices='2|aabbcc',
                    sessions='1|010203|internet|8|8|256|512;2|aabbcc|iot|9|8|64|128',
                    pcc_rules='1|010203|internet|allow-web|8|10|permit out ip from any to assigned',
                    ifc='10|sip:as.ims.example:6060|0|INVITE'))
                db.signature = None
                db.read()
                pub = [p for p in db.public() if p['imsi'] == '901700000000001'][0]
                self.assertEqual(pub['extra_slices'], '2|aabbcc')
                self.assertIn('internet|8|8|256|512', pub['sessions'])
                self.assertIn('allow-web', pub['pcc_rules'])
                self.assertIn('sip:as.ims.example:6060', pub['ifc'])
                db.change(dict(sub, action='edit', key='', op='', name='LEO-Phone-keep2'))
                db.signature = None
                db.read()
                pub = [p for p in db.public() if p['imsi'] == '901700000000001'][0]
                self.assertEqual(pub['extra_slices'], '2|aabbcc')
                self.assertIn('allow-web', pub['pcc_rules'])

            snap = Path(folder) / 'status.tsv'
            mon = server.Monitor(db, snap)
            now = int(time.time())
            snap.write_text(
                'M\t5000\t0\t65000\t0\nscef_orbit_queued=4\nscef_orbit_flushed=4\n'
                'B\t101\t1\t301\tLEO-SAT-01\t301,302\n'
                'U\t901700000000001\t170786818\tConnected\t101\t1200\t2400\tims\t301\tVoLTE\t-\t-\n',
                encoding='utf-8'
            )
            mon.update(now)
            self.assertEqual(mon.state['ue_meta']['901700000000001']['mode'], 'VoLTE')
            self.assertEqual(mon.state['ue_meta']['901700000000001']['apn'], 'ims')
            self.assertEqual(mon.state['metrics']['scef_orbit_flushed'], 4)

    def test_amf_snapshot_is_enough_for_5g_monitor(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'epc.db'
            db = server.Database()
            db.demo = False
            db.path = path
            snap = Path(folder) / 'status.tsv'
            amf_snap = Path(folder) / 'status-amf.tsv'
            mon = server.Monitor(db, snap)
            mon.amf_snapshot = amf_snap
            now = int(time.time())
            amf_snap.write_text(
                'M\t7000\t0\t65000\t0\nng_setup_ok=1\n'
                'B\tn101\t1\t301\tLEO-SAT-gNB\t301\n'
                'U\t901700000000002\t0\tConnected\tn101\t0\t0\tinternet\t301\tNR\t-\t-\n',
                encoding='utf-8'
            )
            mon.update(now)
            self.assertEqual(mon.state['users'][0][0], '901700000000002')
            self.assertEqual(mon.state['users'][0][2], 'Connected')
            self.assertEqual(mon.state['ue_meta']['901700000000002']['mode'], 'NR')
            self.assertEqual(mon.state['ue_meta']['901700000000002']['rat'], 'ntn5gc')
            self.assertEqual(mon.state['bases'][0][0], 'n101')
            self.assertEqual(mon.state['metrics']['ng_setup_ok'], 1)

    def test_ue_rat_classification_and_demo_mix(self):
        self.assertEqual(server.classify_ue_rat({'mode': 'NR'}, True), 'ntn5gc')
        self.assertEqual(server.classify_ue_rat({'mode': 'VoNR'}, False), 'tn5gc')
        self.assertEqual(server.classify_ue_rat({'mode': 'VoLTE', 'apn': 'ims'}), 'lte')
        self.assertEqual(server.classify_ue_rat({'mode': 'UP', 'apn': 'srsapn'}), 'lte')
        self.assertEqual(server.classify_ue_rat({'mode': 'CP', 'apn': 'iot.meter'}), 'iot')
        self.assertEqual(server.classify_ue_rat({'mode': 'Non-IP', 'apn': 'iot'}), 'iot')
        db = server.Database()
        mon = server.Monitor(db)
        mon.update(int(time.time()))
        rats = {meta.get('rat') for meta in mon.state['ue_meta'].values()}
        self.assertEqual(rats, {'ntn5gc', 'tn5gc', 'lte', 'iot'})
        app_js = (server.ROOT / 'app.js').read_text(encoding='utf-8')
        self.assertIn('id="statusRat"', app_js)
        self.assertIn('id="rateRat"', app_js)
        self.assertIn("data-action=\"status_rat\"", app_js)
        html = (server.ROOT / 'index.html').read_text(encoding='utf-8')
        self.assertIn('NTN 5GC', html)
        self.assertIn('TN 5GC', html)
        self.assertIn('LTE EPC', html)
        self.assertIn('IoT EPC', html)
        self.assertIn('接入基站', app_js)
        self.assertIn('DNN / APN', app_js)

    def test_frontend_config_form_matches_backend_fields(self):
        import re as _re
        app_js = (server.ROOT / 'app.js').read_text(encoding='utf-8')
        start = app_js.index('function configView()')
        end = app_js.index('function usersView()', start)
        block = app_js[start:end]
        start = app_js.index('const configFields={')
        end = app_js.index('const configTabSections={', start)
        ui_fields = _re.findall(r"^ ([a-z0-9_]+):\{kind:", app_js[start:end], _re.M)
        expected = [field for field, _s, _k, _t in server.CORE_FIELDS]
        self.assertEqual(len(ui_fields), len(set(ui_fields)), 'Duplicate fields in configFields')
        self.assertEqual(set(ui_fields), set(expected))
        tab_fields = _re.findall(r"fields:\[([^\]]+)\]", app_js[app_js.index('const configTabSections={'):app_js.index('function configFieldHtml')])
        grouped = set()
        for item in tab_fields:
            grouped.update(_re.findall(r"'([a-z0-9_]+)'", item))
        self.assertEqual(grouped, set(expected))
        self.assertIn("id:'ntn5gc'", app_js)
        self.assertIn("id:'tn5gc'", app_js)
        self.assertIn("id:'lte'", app_js)
        self.assertIn("id:'iot'", app_js)

    def test_ntn_5g_and_ims_config_render_and_sighup(self):
        import importlib.util
        import signal
        root = server.ROOT.parent
        tpl_path = root / 'configs' / 'ntn' / 'spaceborne-leo.yaml'
        ims_dir = root / 'configs' / 'ntn' / 'ims'
        spec = importlib.util.spec_from_file_location('render_config', str(root / 'scripts' / 'render_config.py'))
        rc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rc)

        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / 'epc.db'
            with patch.dict(os.environ, {'NTN_TEMPLATE': str(tpl_path), 'NTN_ROOT': str(root)}):
                server._TEMPLATE_CACHE.clear()
                server.init_runtime_db(db_path)
                cfg = server.read_core_config(db_path)
                self.assertEqual(cfg['mcc'], '901')
                self.assertEqual(cfg['mnc'], '70')
                self.assertEqual(cfg['mme_name'], 'tienchu-leo-sat01-mme')
                self.assertEqual(cfg['apn'], 'internet')
                self.assertEqual(cfg['sgi_if_addr'], '10.45.0.1')
                self.assertEqual(cfg['ntn_orbit'], 'leo')
                self.assertEqual(cfg['amf_ntn_enabled'], 'true')
                self.assertEqual(cfg['amf_ntn_orbit'], 'leo')
                self.assertEqual(cfg['ims_pcscf_ip'], '10.46.0.1')
                self.assertEqual(cfg['ims_local_call'], 'true')
                self.assertEqual(cfg['ims_sms_bridge'], 'true')
                # Unsaved DB must not override template in render_config.py
                self.assertEqual(rc.load_settings(str(db_path)), {})

                # Validation checks for 5G NR-NTN and IMS fields
                for bad in (
                    dict(cfg, amf_ntn_enabled='true', amf_ntn_orbit='none'),
                    dict(cfg, nea_algo='NEA0', amf_allow_null_cipher='false'),
                    dict(cfg, ims_sip_port='5091'),  # collides with amf_nas_sms_port
                    dict(cfg, ims_pcscf_ip='127.0.0.1'),
                    dict(cfg, ims_domain='-bad..domain-'),
                ):
                    with self.assertRaises(ValueError):
                        server.validate_core_config(bad)

                db = server.Database()
                db.demo = False
                db.path = db_path
                updated = db.save_core(dict(
                    cfg,
                    mcc='460',
                    mnc='99',
                    ntn_altitude_km='820',
                    amf_name='sat02-amf',
                    amf_region='5',
                    amf_set='12',
                    amf_tac_list='501;502',
                    amf_slice_sst='2',
                    nia_algo='NIA1',
                    nea_algo='NEA1',
                    amf_ntn_altitude_km='820',
                    amf_ntn_rtt_margin_s='5',
                    amf_nas_sms_port='5095',
                    ims_domain='',
                    ims_pcscf_ip='10.46.0.10',
                    ims_sip_port='5062',
                    ims_rx_enable='true',
                    ims_rtpengine_port='2225',
                    ims_reg_expires='1800',
                ))
                self.assertEqual(updated['amf_name'], 'sat02-amf')
                s_map = rc.load_settings(str(db_path))
                self.assertEqual(s_map.get('ntn.saved'), '1')
                nf_out, notes = rc.render_nf_yaml(
                    tpl_path.read_text(encoding='utf-8'),
                    s_map, folder, folder, lambda name: '/opt/fdx/' + name
                )
                self.assertEqual(notes, [])
                self.assertIn('amf_name: sat02-amf', nf_out)
                self.assertIn('altitude_km: 820', nf_out)
                self.assertIn('rtt_margin_s: 5', nf_out)
                self.assertIn('sip_bind_port: 5095', nf_out)
                self.assertIn('ims.mnc099.mcc460.3gppnetwork.org', nf_out)
                kam_out, tokens, flags = rc.render_kamailio(
                    (ims_dir / 'kamailio-ntn-ims.cfg').read_text(encoding='utf-8'),
                    s_map, folder, str(ims_dir / 'cdp-ntn.xml')
                )
                self.assertTrue(kam_out.startswith('#!KAMAILIO\n'))
                self.assertIn('#!define WITH_RX\n', kam_out)
                self.assertIn('10.46.0.10:5062', kam_out)
                self.assertIn('127.0.0.1:5095', kam_out)
                self.assertEqual(tokens['RTPENGINE_PORT'], '2225')
                self.assertIn('WITH_LOCAL_CALL', flags)

                # Verify CoreProcess.restart() sends SIGHUP to NTN_LAUNCHER_PID
                killed = []
                cp = server.CoreProcess(demo=False, db_path=db_path)
                with patch.dict(os.environ, {'NTN_LAUNCHER_PID': '43210'}), \
                        patch.object(server.os, 'name', 'posix'), \
                        patch.object(server, '_pid_alive', lambda p: p == 43210), \
                        patch.object(server.os, 'kill', lambda p, sig: killed.append((p, sig))):
                    res = cp.restart()
                self.assertEqual(res['mode'], 'ntn-reload')
                self.assertEqual(killed, [(43210, getattr(signal, 'SIGUSR1', 10))])

    def test_rat_template_defaults_match_runtime_pools(self):
        import importlib.util
        root = server.ROOT.parent
        spec = importlib.util.spec_from_file_location('render_config', str(root / 'scripts' / 'render_config.py'))
        rc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rc)
        cases = {
            'ground-gateway-leo.yaml': dict(apn='internet', sgi='10.45.0.1', iface='ogstun',
                                            psm='true', scef='true', rtt='5'),
            'ground-gateway-leo-4g.yaml': dict(apn='internet', sgi='10.45.0.1', iface='ogstun',
                                               psm='false', scef='false', rtt='5'),
            'ground-gateway-leo-iot.yaml': dict(apn='iot', sgi='10.47.0.1', iface='ogstun_iot',
                                                psm='true', scef='true', rtt='5'),
            'spaceborne-leo.yaml': dict(apn='internet', sgi='10.45.0.1', iface='ogstun',
                                        psm='true', scef='true', rtt='3'),
        }
        for name, expect in cases.items():
            tpl = root / 'configs' / 'ntn' / name
            raw = rc.dump_defaults(tpl.read_text(encoding='utf-8'))
            self.assertEqual(raw['mme.apn'], expect['apn'], name)
            self.assertEqual(raw['mme.dns_addr'], '8.8.8.8', name)
            self.assertEqual(raw['spgw.sgi_if_addr'], expect['sgi'], name)
            self.assertEqual(raw['spgw.sgi_if_name'], expect['iface'], name)
            self.assertEqual(raw['mme.psm_enable'], expect['psm'], name)
            self.assertEqual(raw['mme.scef_enable'], expect['scef'], name)
            self.assertEqual(raw['amf.ntn_rtt_margin_s'], expect['rtt'], name)
            self.assertEqual(raw['mme.scef_peer_addr'], '127.0.0.1', name)
            with patch.dict(os.environ, {'NTN_TEMPLATE': str(tpl), 'NTN_ROOT': str(root)}):
                server._TEMPLATE_CACHE.clear()
                cfg = server.read_core_config(None)
            self.assertEqual(cfg['apn'], expect['apn'], name)
            self.assertNotEqual(cfg['apn'], 'srsapn', name)
            server.validate_core_config(cfg)
            text = tpl.read_text(encoding='utf-8')
            self.assertNotIn('10.46.0.1\n    - 8.8.8.8', text)
            self.assertIn('mtu: 1358', text)
            if name.endswith('-4g.yaml') or name.endswith('-iot.yaml'):
                self.assertIn('no_scp: true', text)
                smf_block = text.split('\nsmf:\n', 1)[1].split('\nupf:\n', 1)[0]
                self.assertNotIn('sbi:', smf_block)
                self.assertNotIn('127.0.0.200', smf_block)

    def test_public_client_ip_rejection_and_auth_hardening(self):
        # Unit checks on client_ip_allowed & host_allowed (including 0.0.0.0 / ::)
        for bad_ip in ('8.8.8.8', '1.1.1.1', '0.0.0.0', '::', '::ffff:8.8.8.8',
                       '::ffff:0.0.0.0', '2001:4860:4860::8888', ''):
            self.assertFalse(server.client_ip_allowed(bad_ip), bad_ip)
        for good_ip in ('127.0.0.1', '192.168.1.250', '10.45.0.2', '172.16.0.1',
                        '::1', '::ffff:192.168.1.10', 'fd00:7372:7365:7063::1', 'fe80::1%eth0'):
            self.assertTrue(server.client_ip_allowed(good_ip), good_ip)
        self.assertFalse(server.host_allowed('0.0.0.0:5000'))
        self.assertFalse(server.host_allowed('[::]:5000'))

        # Live HTTP server simulating public client_address ('8.8.8.8', 54321) even with Host: localhost
        fake_peer = ['8.8.8.8']

        class SpoofedClientHandler(server.Handler):
            def setup(self):
                self.client_address = (fake_peer[0], 54321)
                super().setup()

            def log_message(self, *args):
                pass

        httpd = server.ThreadingHTTPServer(('127.0.0.1', 0), SpoofedClientHandler)
        store = server.UserStore(demo=True)
        with patch.multiple(server, create=True, db=self.db, monitor=server.Monitor(self.db),
                            users=store, coreproc=server.CoreProcess(demo=True),
                            sessions={}, attempts={}, lock=threading.Lock()):
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                # 1) Public IP 8.8.8.8 must get 403 on BOTH GET / (static) and POST /api/login even with Host: localhost
                for method, path, body in (
                    ('GET', '/', None),
                    ('GET', '/api/session', None),
                    ('POST', '/api/login', json.dumps({'user': 'admin', 'password': 'admin'})),
                ):
                    conn = http.client.HTTPConnection(*httpd.server_address, timeout=3)
                    try:
                        hdrs = {'Host': 'localhost', 'X-EPC': '1', 'Content-Type': 'application/json'}
                        conn.request(method, path, body, hdrs)
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 403, (method, path))
                    finally:
                        conn.close()

                # 2) Per-IP login rate limit: 6 failures from 192.168.1.10 must NOT lock out 192.168.1.20
                fake_peer[0] = '192.168.1.10'
                for expected in (401, 401, 401, 401, 401, 401, 429):
                    conn = http.client.HTTPConnection(*httpd.server_address, timeout=3)
                    try:
                        conn.request('POST', '/api/login',
                                     json.dumps({'user': 'nosuchuser', 'password': 'bad'}),
                                     {'Host': 'localhost', 'X-EPC': '1', 'Content-Type': 'application/json'})
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, expected)
                    finally:
                        conn.close()

                fake_peer[0] = '192.168.1.20'
                conn = http.client.HTTPConnection(*httpd.server_address, timeout=3)
                try:
                    conn.request('POST', '/api/login',
                                 json.dumps({'user': 'admin', 'password': 'admin'}),
                                 {'Host': 'localhost', 'X-EPC': '1', 'Content-Type': 'application/json'})
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode('utf-8'))
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(data['must_change'])
                finally:
                    conn.close()

                # 3) Missing /satellite.png returns 404 instead of unhandled FileNotFoundError
                with patch.object(Path, 'is_file', autospec=True,
                                  side_effect=lambda p: False if p.name == 'satellite.png' else os.path.isfile(str(p))):
                    conn = http.client.HTTPConnection(*httpd.server_address, timeout=3)
                    try:
                        conn.request('GET', '/satellite.png', headers={'Host': 'localhost'})
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 404)
                    finally:
                        conn.close()
            finally:
                httpd.shutdown()
                thread.join()
                httpd.server_close()

    def test_pcc_arp_preservation_orphan_slices_and_targeted_sqn(self):
        import sqlite3
        import struct
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / 'epc.db'
            # Simulate a pre-existing legacy subscriber_pcc_rules table WITHOUT arp_* columns
            raw_conn = sqlite3.connect(str(db_path))
            raw_conn.execute('''
                CREATE TABLE subscriber_pcc_rules (
                  imsi TEXT NOT NULL, sst INTEGER NOT NULL, sd TEXT NOT NULL DEFAULT '',
                  dnn TEXT NOT NULL, rule_id TEXT NOT NULL, qci INTEGER NOT NULL DEFAULT 9,
                  precedence INTEGER NOT NULL DEFAULT 255, flow TEXT NOT NULL DEFAULT '',
                  flow_direction INTEGER NOT NULL DEFAULT 3, mbr_ul_kbps INTEGER NOT NULL DEFAULT 0,
                  mbr_dl_kbps INTEGER NOT NULL DEFAULT 0, gbr_ul_kbps INTEGER NOT NULL DEFAULT 0,
                  gbr_dl_kbps INTEGER NOT NULL DEFAULT 0,
                  PRIMARY KEY (imsi, sst, sd, dnn, rule_id)
                )
            ''')
            raw_conn.commit()
            raw_conn.close()

            # open_epc_db must migrate arp_priority, arp_preempt_cap, arp_preempt_vuln cleanly
            conn = server.open_epc_db(db_path)
            pcc_cols = {r[1] for r in conn.execute('PRAGMA table_info(subscriber_pcc_rules)')}
            conn.close()
            self.assertTrue({'arp_priority', 'arp_preempt_cap', 'arp_preempt_vuln'}.issubset(pcc_cols))

            db = server.Database()
            db.demo = False
            db.path = db_path

            # Reject XML metacharacters / empty method in IFC, and >15 digits in MSISDN
            for bad_field in (
                {'ifc': '10|sip:as.example;foo="bar"|0|INVITE'},
                {'ifc': '10|sip:<script>|0|INVITE'},
                {'ifc': '10|sip:as.example|0|'},
                {'msisdn': '+861390000000123456'},
            ):
                with self.assertRaises(ValueError):
                    db.change(dict(self.data, **bad_field))

            # Add two subscribers: sub1 with extended sessions/pcc_rules and orphan (sst, sd) slices + uppercase SD
            imsi1 = '901700000000201'
            imsi2 = '901700000000202'
            db.change(dict(
                self.data,
                imsi=imsi1,
                ip='dynamic',
                msisdn='+8613900000201',
                slice_sst='1',
                slice_sd='AABBCC',
                extra_slices='',  # intentionally empty to verify auto-registration of orphan slices!
                sessions='1|AABBCC|ims|5|1|1000|1000;2|DDEEFF|internet|8|6|500|1000|2|2|1|10.45.0.50',
                pcc_rules='3|010203|iot|voice-gbr|1|10|permit out ip from any to assigned|2|128|256|64|64|3|2|2',
                ifc='10|sip:as.ims.example:5065|0|MESSAGE',
            ))
            db.change(dict(self.data, imsi=imsi2, ip='dynamic', sqn='000000000020'))

            conn = server.open_epc_db(db_path)
            try:
                # 1) Leading '+' stripped from MSISDN and slice_sd lowercased
                s1 = conn.execute('SELECT msisdn, slice_sd FROM subscribers WHERE imsi=?', (imsi1,)).fetchone()
                self.assertEqual((s1['msisdn'], s1['slice_sd']), ('8613900000201', 'aabbcc'))

                # 2) subscriber_slices auto-registered default (1, 'aabbcc') + orphan (2, 'ddeeff') + orphan (3, '010203')
                slices = list(conn.execute(
                    'SELECT sst, sd, is_default FROM subscriber_slices WHERE imsi=? ORDER BY is_default DESC, sst',
                    (imsi1,)))
                self.assertEqual([(r['sst'], r['sd'], r['is_default']) for r in slices], [
                    (1, 'aabbcc', 1),
                    (2, 'ddeeff', 0),
                    (3, '010203', 0),
                ])

                # 3) IMS QCI=5 defaulted arp_preempt_cap=2 (ENABLED); internet extended fields stored
                ims_sess = conn.execute(
                    'SELECT arp_preempt_cap, arp_preempt_vuln, session_type FROM subscriber_sessions '
                    'WHERE imsi=? AND dnn=?', (imsi1, 'ims')).fetchone()
                self.assertEqual(tuple(ims_sess), (2, 1, 3))

                # 4) Simulate concurrent C core advancing SQN on BOTH imsi1 and untouched imsi2
                conn.execute('UPDATE subscribers SET sqn=? WHERE imsi=?', ('000000000888', imsi1))
                conn.execute('UPDATE subscribers SET sqn=? WHERE imsi=?', ('000000000999', imsi2))
                conn.commit()
            finally:
                conn.close()

            # Edit imsi1 using 7-field shorthand WITHOUT changing sqn -> must preserve extended PCC/session cols AND live SQNs!
            db.change(dict(
                self.data,
                action='edit',
                imsi=imsi1,
                name='Edited-Sub1',
                key='',
                op='',
                sqn='',
                ip='dynamic',
                slice_sst='1',
                slice_sd='AABBCC',
                sessions='1|aabbcc|ims|5|1|2000|2000;2|ddeeff|internet|8|6|600|1200',
                pcc_rules='3|010203|iot|voice-gbr|1|20|permit out ip from any to assigned',
            ))

            conn = server.open_epc_db(db_path)
            try:
                sqn1 = conn.execute('SELECT sqn FROM subscribers WHERE imsi=?', (imsi1,)).fetchone()['sqn']
                sqn2 = conn.execute('SELECT sqn FROM subscribers WHERE imsi=?', (imsi2,)).fetchone()['sqn']
                self.assertEqual(sqn1, '000000000888')
                self.assertEqual(sqn2, '000000000999')
                ext_sess = conn.execute(
                    'SELECT ambr_ul_kbps, arp_preempt_cap, arp_preempt_vuln, session_type, ip_alloc '
                    'FROM subscriber_sessions WHERE imsi=? AND dnn=?', (imsi1, 'internet')).fetchone()
                self.assertEqual(tuple(ext_sess), (600, 2, 2, 1, '10.45.0.50'))
                ext_pcc = conn.execute(
                    'SELECT precedence, flow_direction, mbr_ul_kbps, mbr_dl_kbps, gbr_ul_kbps, gbr_dl_kbps, '
                    'arp_priority, arp_preempt_cap, arp_preempt_vuln '
                    'FROM subscriber_pcc_rules WHERE imsi=? AND rule_id=?', (imsi1, 'voice-gbr')).fetchone()
                self.assertEqual(tuple(ext_pcc), (20, 2, 128, 256, 64, 64, 3, 2, 2))
            finally:
                conn.close()

            # Create .sqn WAL with higher SQNs for imsi1 & imsi2, then explicitly reset imsi1 SQN and delete imsi2
            wal_path = Path(str(db_path) + '.sqn')
            wal_path.write_bytes(
                server._pack_sqn_wal_record(int(imsi1), 0x888) +
                server._pack_sqn_wal_record(int(imsi2), 0x999)
            )
            db.change(dict(self.data, action='edit', imsi=imsi1, name='Reset-SQN',
                           key='', op='', sqn='000000000040', ip='dynamic'))
            db.change(dict(action='delete', imsi=imsi2))
            wal_bytes = wal_path.read_bytes()
            self.assertEqual(len(wal_bytes), 28)
            rec_imsi = struct.unpack('=Q', wal_bytes[:8])[0]
            rec_sqn = int.from_bytes(wal_bytes[8:14], 'big')
            self.assertEqual((rec_imsi, rec_sqn), (int(imsi1), 0x40))

            # Verify dual-stack _sync_core_subscribers sends reload + detach to BOTH MME (:9091) and AMF (:9092)
            calls = []
            with patch.object(server, 'admin_http_call',
                              side_effect=lambda url, method, path, payload=None, timeout=None:
                              (calls.append((url, method, path, payload)) or (200, {'ok': True}))):
                db.change(dict(action='toggle', imsi=imsi1, enabled='0'))
            self.assertIn(('http://127.0.0.1:9091', 'POST', '/api/admin/subscribers/reload', {}), calls)
            self.assertIn(('http://127.0.0.1:9092', 'POST', '/api/admin/subscribers/reload', {}), calls)
            self.assertIn(('http://127.0.0.1:9091', 'POST', '/api/admin/ue', {'action': 'detach', 'imsi': imsi1}), calls)
            self.assertIn(('http://127.0.0.1:9092', 'POST', '/api/admin/ue', {'action': 'detach', 'imsi': imsi1}), calls)

    def test_dual_stack_monitor_merges_mme_and_amf_metrics_and_apns(self):
        with tempfile.TemporaryDirectory() as folder:
            db = server.Database()
            db.demo = False
            db.path = Path(folder) / 'epc.db'
            mme_snap = Path(folder) / 'status.tsv'
            amf_snap = Path(folder) / 'status-amf.tsv'
            mon = server.Monitor(db, mme_snap)
            mon.amf_snapshot = amf_snap
            now = int(time.time())
            mme_snap.write_text(
                'M\t8000\t0\t65529\t0\n'
                's1_setup_ok=2\nspgw_sessions=4\nspgw_dl_expired=19\nadmin_force_detaches=3\n'
                'B\t101\t1\t301\tLTE-eNB\t301\n'
                'U\t901700000000001\t170721282\tConnected\t101\t100\t200\tinternet\t301\tUP\t-\t-\n'
                'A\t1\tinternet\t10.45.0.0/16\t10.45.0.1\t0\t65533\t65529\t4\n',
                encoding='utf-8',
            )
            amf_snap.write_text(
                'M\t8100\t0\t65530\t0\n'
                'ng_setup_ok=1\nspgw_sessions=3\nspgw_dl_expired=0\nadmin_force_detaches=2\n'
                'B\tn201\t1\t301\tNR-gNB\t301\n'
                'U\t901700000000002\t170721283\tConnected\tn201\t300\t400\tinternet\t301\tNR\t-\t-\n'
                'A\t1\tinternet\t10.45.0.0/16\t10.45.0.1\t0\t65533\t65530\t3\n'
                'A\t2\tims\t10.46.0.0/16\t10.46.0.1\t0\t65533\t65532\t1\n',
                encoding='utf-8',
            )
            mon.update(now)
            self.assertEqual(mon.state['metrics']['spgw_sessions'], 7)
            self.assertEqual(mon.state['metrics']['admin_force_detaches'], 5)
            self.assertEqual(mon.state['metrics']['spgw_dl_expired'], 19)
            apns_by_name = {p['apn']: p for p in mon.state['apns']}
            self.assertEqual(apns_by_name['internet']['active_sessions'], 7)
            self.assertEqual(apns_by_name['internet']['free'], 65533 - 7)
            self.assertEqual(apns_by_name['ims']['active_sessions'], 1)
            self.assertEqual(mon.state['free'], 65533 - 7)

    def test_spaceborne_pool_size_and_nf_yaml_field_rendering(self):
        import importlib.util
        root = server.ROOT.parent
        tpl_path = root / 'configs' / 'ntn' / 'spaceborne-leo.yaml'
        spec = importlib.util.spec_from_file_location('render_config', str(root / 'scripts' / 'render_config.py'))
        rc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rc)

        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / 'epc.db'
            with patch.dict(os.environ, {'NTN_TEMPLATE': str(tpl_path), 'NTN_ROOT': str(root), 'EPC_ADMIN_URL': ''}):
                server._TEMPLATE_CACHE.clear()
                server.init_runtime_db(db_path)
                cfg = server.read_core_config(db_path)
                self.assertEqual(cfg['ue_ip_pool_size'], '65533')
                db = server.Database()
                db.demo = False
                db.path = db_path
                db.core = cfg
                db.gateway = server.IPv4(cfg['sgi_if_addr'])
                db.capacity = int(cfg['ue_ip_pool_size'])
                db.net = server.subnet(db.gateway, db.capacity)
                db.apn_profiles = server.parse_apn_profiles_cfg(cfg.get('apn_profiles', ''))
                self.assertEqual(str(db.net), '10.45.0.0/16')
                # Static IP 10.45.200.10 inside 10.45.0.0/16 must be accepted!
                db.change(dict(self.data, imsi='901700000000301', ip='10.45.200.10'))
                self.assertEqual(db.rows['901700000000301'][9], '10.45.200.10')

                # Save customized bind addrs, DNS, SGi pool, metrics port, and SCEF identities
                db.save_core(dict(
                    cfg,
                    mme_bind_addr='192.168.10.10',
                    gtpu_bind_addr='192.168.10.10',
                    dns_addr='114.114.114.114',
                    dns_ipv6_addr='2400:3200::1',
                    sgi_if_addr='10.55.0.1',
                    sgi_if_name='ogstun0',
                    apn_profiles=(
                        'ims:10.46.0.0/16:2001:db8:caff::/64:isolate_ues=0;'
                        'iot:10.47.0.0/16:2001:db8:cb00::/64:isolate_ues=1;'
                        'iot.sensor:10.48.0.0/24:isolate_ues=1'
                    ),
                    strict_apn_match='true',
                    metrics_bind_addr='127.0.0.2',
                    metrics_port='9095',
                    scef_origin_host='mme.custom.ntn',
                    scef_origin_realm='custom.ntn',
                ))
                self.assertEqual(db.reload_admin_url(), 'http://127.0.0.2:9095')
                s_map = rc.load_settings(str(db_path))
                nf_out, notes = rc.render_nf_yaml(
                    tpl_path.read_text(encoding='utf-8'),
                    s_map, folder, folder, lambda name: '/opt/fdx/' + name,
                )
                self.assertEqual(notes, [])
                out_lines = nf_out.splitlines(True)
                self.assertEqual(rc.yaml_get(out_lines, ('mme', 's1ap', 'server', 'address')), '192.168.10.10')
                # UPF gets 192.168.10.10 while SGW-U stays on 127.0.0.6 so dual-stack UDP 2152 never collides!
                self.assertEqual(rc.yaml_get(out_lines, ('upf', 'gtpu', 'server', 'address')), '192.168.10.10')
                self.assertEqual(rc.yaml_get(out_lines, ('sgwu', 'gtpu', 'server', 'address')), '127.0.0.6')
                self.assertEqual(rc.yaml_get(out_lines, ('mme', 'ntn', 'admin_bind_addr')), '127.0.0.2')
                self.assertEqual(rc.yaml_get(out_lines, ('mme', 'ntn', 'admin_port')), '9095')
                self.assertEqual(rc.yaml_get(out_lines, ('mme', 'ntn', 'scef', 'origin_host')), 'mme.custom.ntn')
                self.assertEqual(rc.yaml_get(out_lines, ('mme', 'ntn', 'scef', 'origin_realm')), 'custom.ntn')
                self.assertEqual(rc.yaml_get(out_lines, ('upf', 'ntn', 'strict_apn_match')), 'true')
                d_after = rc.dump_defaults(nf_out)
                self.assertEqual(d_after['mme.dns_addr'], '114.114.114.114')
                self.assertEqual(d_after['mme.dns_ipv6_addr'], '2400:3200::1')
                self.assertEqual(d_after['spgw.sgi_if_addr'], '10.55.0.1')
                self.assertEqual(d_after['spgw.sgi_if_name'], 'ogstun0')
                self.assertIn('ims:10.46.0.0/16', d_after['spgw.apn_profiles'])
                self.assertIn('iot.sensor:10.48.0.0/24:isolate_ues=1', d_after['spgw.apn_profiles'])


if __name__ == '__main__':
    unittest.main()
