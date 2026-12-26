import contextlib
import io
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import ops


class Operations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base/'mimivent'
        self.root.mkdir()
        self.backup = self.base/'snapshot'
        self.dest = self.base/'new'
        self.app = ops.Deployment(self.root, 'nas')
        self.secret = 'private-test-value-only-12345678'

    def fixture(self, mode='nas'):
        app = self.app = ops.Deployment(self.root, mode)
        for name in app.code:
            src = Path(__file__).parent/name
            if src.is_dir():
                shutil.copytree(src, self.root/name, ignore=shutil.ignore_patterns('__pycache__'))
            else:
                shutil.copy2(src, self.root/name)
        for name in app.state[1:] + ['data/time-health', 'logs/'+Path(app.state[-1]).name]:
            (self.root/name).mkdir(parents=True,exist_ok=True)
        for name in ('acl','mosquitto.conf'):
            shutil.copyfile(Path(__file__).parent/app.broker/name, self.root/app.broker/name)
        (self.root/app.broker/'passwords').write_text('mimivent:$test')
        (self.root/app.state[-2]/'auth.sqlite').write_bytes(b'preserve')
        (self.root/app.env).write_text('NAS_IP=192.168.2.8\nGATEWAY_PUBLIC_HOST=gw.test\n'
                                      'MQTT_PUBLIC_HOST=mqtt.test\nMQTT_USERNAME=mimivent\n'
                                      'MQTT_PASSWORD='+self.secret+'\n')

    def cert(self, folder, key, cert, san):
        folder.mkdir(parents=True,exist_ok=True)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2',
                        '-keyout',folder/key,'-out',folder/cert,'-subj','/CN=test',
                        '-addext','subjectAltName='+san],check=True,capture_output=True)

    def test_port_probe_rejects_listener_but_allows_closed_connection(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            address = listener.getsockname()
            with self.assertRaisesRegex(ValueError, '无法绑定'):
                ops.check_tcp_port(*address)
            with socket.create_connection(address, timeout=2) as client:
                conn, _ = listener.accept()
                conn.close()
                self.assertEqual(client.recv(1), b'')
        ops.check_tcp_port(*address)

    def test_real_compose_and_tls(self):
        for mode in ('nas','remote'):
            with self.subTest(mode=mode):
                if mode=='remote':
                    self.root = self.base/'remote'
                    self.root.mkdir()
                self.fixture(mode)
                self.cert(self.root/'tls','key.pem','cert.pem',
                          'IP:192.168.2.8' if mode=='nas' else 'DNS:gw.test')
                if mode=='remote':
                    tls = self.root/'remote/tls'
                    self.cert(tls,'server-key.pem','server.pem','DNS:mqtt.test')
                    shutil.copyfile(tls/'server.pem',tls/'ca.pem')
                model = json.loads(self.app.compose('config','--format','json'))
                for service, config in model['services'].items():
                    mounts = {v['target']:Path(v['source']).relative_to(self.root).as_posix()
                              for v in config['volumes']}
                    self.assertEqual(mounts,self.app.mounts[service])
                output=io.StringIO()
                with contextlib.redirect_stdout(output):
                    _,port = self.app.check()
                self.assertEqual(port,8444)
                self.assertNotIn(self.secret, output.getvalue())
                with patch('scripts.ops.socket.socket') as sock:
                    sock.return_value.__enter__.return_value.bind.side_effect=OSError()
                    with contextlib.redirect_stdout(output), self.assertRaisesRegex(ValueError,'无法绑定'):
                        self.app.check(ports=True)

    def records(self, status):
        return [{'Config':{'Labels':{'com.docker.compose.project.working_dir':str(self.root),
                                    'com.docker.compose.service':service}},
                 'State':{'Status':status},
                 'Mounts':[{'Type':'bind','Source':str(self.root/value),'Destination':key}
                           for key,value in mounts.items()]}
                for service,mounts in self.app.mounts.items()]

    def snapshot(self, status='exited'):
        with patch.object(self.app,'compose',return_value=b'a\nb\n'), \
             patch('scripts.ops.run',return_value=json.dumps(self.records(status)).encode()):
            self.app.snapshot(self.backup)

    def test_wrong_mount_cannot_be_backed_up(self):
        self.fixture()
        records = self.records('exited')
        records[0]['Mounts'][0]['Source'] = str(self.root/'other')
        with patch.object(self.app,'compose',return_value=b'a\nb\n'), \
             patch('scripts.ops.run',return_value=json.dumps(records).encode()):
            with self.assertRaisesRegex(ValueError,'实际挂载'):
                self.app.snapshot(self.backup)
        self.assertFalse(self.backup.exists())

    def test_restore_and_stage_upgrade(self):
        self.fixture()
        old = (self.root/'server.mjs').read_bytes()
        self.snapshot()
        (self.root/'server.mjs').write_bytes(b'candidate')
        self.app.restore(self.backup,self.dest)
        self.assertEqual((self.dest/'server.mjs').read_bytes(),old)
        with self.assertRaises(ValueError):
            self.app.restore(self.backup,self.dest)
        upgrade=self.base/'candidate'
        self.app.restore(self.backup,upgrade,True)
        self.assertEqual((upgrade/'server.mjs').read_bytes(),b'candidate')
        self.assertEqual((upgrade/'data/gateway/auth.sqlite').read_bytes(),b'preserve')
        self.assertEqual((upgrade/'.env').read_bytes(),(self.root/'.env').read_bytes())

    def test_remote_backup_rejects_tampering_and_wrong_mode(self):
        self.fixture('remote')
        self.snapshot()
        self.app.restore(self.backup,self.dest)
        self.assertEqual((self.dest/'data/remote-gateway/auth.sqlite').read_bytes(),b'preserve')
        with self.assertRaisesRegex(ValueError,'模式'):
            ops.Deployment(self.root,'nas').restore(self.backup,self.base/'other')
        (self.backup/'payload/.env.remote').write_text('changed')
        with self.assertRaisesRegex(ValueError,'校验'):
            self.app.restore(self.backup,self.base/'other')
        self.assertFalse((self.base/'other').exists())

    def test_no_hot_copy_or_symlink(self):
        self.fixture()
        with self.assertRaisesRegex(ValueError,'停止'):
            self.snapshot('running')
        (self.root/'tls/link').symlink_to(self.root/'.env')
        with self.assertRaisesRegex(ValueError,'软链接'):
            self.snapshot()
        self.assertFalse(self.backup.exists())

    def test_install_is_idempotent(self):
        with patch.object(self.app,'compose',return_value=b'a\nb'), \
             patch('scripts.ops.run',return_value=json.dumps(self.records('running')).encode()), \
             patch.object(self.app,'doctor') as doctor:
            self.app.install(True)
            self.app.compose.assert_called_once_with('ps','-aq','gateway','mosquitto')
            doctor.assert_called_once()

    def test_prepare_preserves_existing_credentials(self):
        self.fixture()
        original=ops.run
        def fake(args,*a,**kw):
            if args[0]=='docker':
                pw=Path(args[args.index('-v')+1].split(':')[0])/'passwords'
                pw.write_text('mimivent:$hashed')
                return b''
            return original(args,*a,**kw)
        with patch('scripts.ops.os.geteuid',return_value=0),patch('scripts.ops.os.chown'),patch('scripts.ops.run',side_effect=fake):
            self.app.prepare_nas(self.dest,'192.168.2.7',1000,1000)
            original_env=(self.dest/'.env').read_bytes()
            with self.assertRaises(ValueError):
                self.app.prepare_nas(self.dest,'192.168.2.7',1000,1000)
            self.assertEqual((self.dest/'.env').read_bytes(), original_env)
            self.assertEqual((self.dest/'.env').stat().st_mode & 0o777,0o600)
            self.assertFalse((self.dest/'data/gateway/auth.sqlite').exists())

    def test_health_requires_all_three_signals_and_matching_certificate(self):
        good = dict(ok=True, mqttConnected=True, timeSyncReady=True)
        with patch('scripts.ops.ssl.create_default_context'), \
             patch('scripts.ops.http.client.HTTPSConnection') as client, \
             patch('scripts.ops.run', return_value=b'expected'):
            conn = client.return_value
            conn.sock.getpeercert.return_value = b'expected'
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps(good).encode()
            ops.health('gateway.test', 8444, 'cert.pem')
            conn.request.assert_called_once_with('GET', '/healthz')
            for field in good:
                response.read.return_value = json.dumps({**good, field:False}).encode()
                with self.assertRaises(ValueError):
                    ops.health('gateway.test', 8444, 'cert.pem')
            conn.sock.getpeercert.return_value = b'wrong'
            with self.assertRaisesRegex(ValueError, '证书'):
                ops.health('gateway.test', 8444, 'cert.pem')
            self.assertEqual(conn.close.call_count, 5)

    def test_first_install_checks_ports_before_starting(self):
        with patch.object(self.app, 'compose', return_value=b'') as compose, \
             patch.object(self.app, 'check') as check, patch.object(self.app, 'doctor') as doctor:
            self.app.install(False)
            check.assert_called_once_with(ports=True)
            compose.assert_called_with('up', '-d', '--no-build')
            doctor.assert_called_once_with(wait=True)

    @contextlib.contextmanager
    def running(self, mode='nas', fail=None):
        self.fixture(mode)
        events = []
        status = {'gateway': 'running', 'mosquitto': 'running'}
        ids = {'gateway': 'a' * 64, 'mosquitto': 'b' * 64}

        def docker(args, error, **kwargs):
            if args[1] == 'context':
                return b'unix:///var/run/docker.sock'
            if args[1] == 'inspect':
                rows = self.records('running')
                for row in rows:
                    service = row['Config']['Labels']['com.docker.compose.service']
                    row['Id'] = ids[service]
                    row['State']['Status'] = status[service]
                return json.dumps(rows).encode()
            op, container = args[1:]
            service = next(name for name, value in ids.items() if value == container)
            events.append((op, service))
            if fail == events[-1]:
                raise ValueError(error)
            status[service] = {'start': 'running', 'stop': 'exited'}[op]
            return b''

        with patch.dict('os.environ', {'DOCKER_HOST':'', 'DOCKER_CONTEXT':''}), \
             patch.object(self.app, 'compose', return_value=b'a\nb\n'), \
             patch('scripts.ops.run', side_effect=docker), \
             patch.object(self.app, 'check'), patch.object(self.app, 'doctor'), \
             contextlib.redirect_stderr(io.StringIO()):
            yield events

    def test_automatic_cold_backup_starts_original_ids_in_order(self):
        with self.running('remote') as events:
            self.app.snapshot(self.backup, restart=True)
            self.assertEqual(events, [('stop','gateway'),('stop','mosquitto'),
                                      ('start','mosquitto'),('start','gateway')])
            self.app.doctor.assert_called_once_with(wait=True)
            self.app.verify(self.backup)

    def test_recover_from_partial_stop(self):
        with self.running(fail=('stop','mosquitto')) as events:
            with self.assertRaisesRegex(ValueError, '停止原容器'):
                self.app.snapshot(self.backup, restart=True)
            self.assertEqual(events[-2:], [('start','mosquitto'),('start','gateway')])
            self.app.doctor.assert_called_once_with(wait=True)
            self.assertFalse(self.backup.exists())

    def test_restart_after_interrupted_copy(self):
        with self.running() as events, patch('scripts.ops.copy_item',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.app.snapshot(self.backup, restart=True)
            self.assertEqual(events[-2:], [('start','mosquitto'),('start','gateway')])
            self.app.doctor.assert_called_once_with(wait=True)
            self.assertFalse(self.backup.exists())

    def test_failed_broker_restart_does_not_skip_gateway(self):
        with self.running(fail=('start','mosquitto')) as events:
            with self.assertRaisesRegex(ValueError, 'mosquitto'):
                self.app.snapshot(self.backup, restart=True)
            self.assertEqual(events[-1], ('start','gateway'))
            self.app.verify(self.backup)

    def test_no_stop_for_unsafe_target_or_wrong_context(self):
        with self.running() as events:
            with self.assertRaises(ValueError):
                self.app.snapshot(self.root/'backup', restart=True)
            with self.assertRaises(ValueError):
                self.app.snapshot(self.base, restart=True)
            with patch.dict('os.environ', {'DOCKER_HOST':'tcp://example.test'}):
                with self.assertRaisesRegex(ValueError,'覆盖'):
                    self.app.snapshot(self.backup, restart=True)
            with ops.maintenance(self.root), self.assertRaisesRegex(ValueError,'已有冷备'):
                self.app.snapshot(self.backup, restart=True)
            self.assertFalse(events)

    def test_metadata_and_empty_directory_protection(self):
        self.fixture()
        self.snapshot()
        env = self.backup/'payload/.env'
        original = env.stat().st_mode
        env.chmod(original ^ 0o040)
        with self.assertRaisesRegex(ValueError,'权限'):
            self.app.restore(self.backup,self.dest,True)
        env.chmod(original)
        (self.backup/'payload/tls').rmdir()
        with self.assertRaisesRegex(ValueError,'缺少'):
            self.app.verify(self.backup)
        self.assertFalse(self.dest.exists())

    def test_corrupt_copy_is_not_published_on_upgrade(self):
        self.fixture('remote')
        self.snapshot()
        copy = ops.copy_item
        def corrupt(src,dest):
            copy(src,dest)
            if dest.name == 'auth.sqlite':
                dest.write_bytes(b'bad')
        with patch('scripts.ops.copy_item',side_effect=corrupt):
            with self.assertRaisesRegex(ValueError,'恢复后'):
                self.app.restore(self.backup,self.dest,True)
        self.assertFalse(self.dest.exists())
        self.app.verify(self.backup)

    def test_legacy_manifest_still_restores(self):
        self.fixture()
        self.snapshot()
        path = self.backup/'manifest.json'
        manifest = json.loads(path.read_text())
        path.write_text(json.dumps({k:manifest[k] for k in ('mode','sha256')}))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.app.restore(self.backup,self.dest)
        self.assertIn('旧版备份',err.getvalue())
        self.assertEqual((self.dest/'.env').read_bytes(),(self.root/'.env').read_bytes())

    def exercise_migration(self, mode):
        import hashlib
        import sqlite3
        node = shutil.which('node')
        if not node or subprocess.run([node, '-e', "require('node:sqlite')"],
                                      capture_output=True).returncode:
            self.skipTest('需要 Node 22.22.2 的 node:sqlite')
        self.fixture(mode)
        data = self.app.state[-2]
        db_file = self.root/data/'gateway.sqlite'
        db = sqlite3.connect(db_file)
        try:
            db.execute('''CREATE TABLE app_credentials (
                app_instance_id TEXT PRIMARY KEY, device_id TEXT NOT NULL,
                token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL,
                created_at INTEGER NOT NULL, revoked_at INTEGER)''')
            for key, revoked in [('a', None), ('b', 2)]:
                token_hash = hashlib.sha256((key * 43).encode()).hexdigest()
                db.execute('INSERT INTO app_credentials VALUES (?,?,?,?,?,?,?)',
                           (key * 32, 'd' * 32, token_hash, 'control', '测试手机', 1, revoked))
            db.commit()
        finally:
            db.close()
        original = ops.digest(db_file)
        self.snapshot()
        self.app.restore(self.backup, self.dest, upgrade=True)
        # 使用候选目录实际授权模块进行迁移。第二次打开模拟数据库重启。
        probe = """
          import {DatabaseSync} from 'node:sqlite';
          import {AuthorizationStore} from './auth_store.mjs';
          import assert from 'node:assert/strict';
          const dir = process.argv[1];
          const db = new DatabaseSync(dir + '/gateway.sqlite');
          const auth = new AuthorizationStore(db, dir);
          const phone = key => auth.authenticateApp({headers: {
            authorization: 'Bearer ' + key.repeat(43),
            'x-app-instance-id': key.repeat(32),
          }}, 'd'.repeat(32));
          assert.ok(phone('a').entry);
          assert.equal(phone('b').status, 403);
          assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
          db.close();
        """
        for _ in range(2):
            subprocess.run([node, '--input-type=module', '-e', probe, data],
                           cwd=self.dest, check=True, capture_output=True)
        self.assertNotEqual(ops.digest(self.dest/data/'gateway.sqlite'), original)
        self.assertEqual(ops.digest(db_file), original)
        rollback = self.base/'rollback'
        self.app.restore(self.backup, rollback)
        self.assertEqual(ops.digest(rollback/data/'gateway.sqlite'), original)
        self.assertEqual(ops.digest(rollback/self.app.env), ops.digest(self.root/self.app.env))

    def test_nas_migration_and_rollback(self):
        self.exercise_migration('nas')

    def test_remote_migration_and_rollback(self):
        self.exercise_migration('remote')

    def test_unhealthy_restart_keeps_backup_but_reports_failure(self):
        with self.running() as events:
            self.app.doctor.side_effect = ValueError('时钟未就绪')
            with self.assertRaisesRegex(ValueError, '时钟未就绪'):
                self.app.snapshot(self.backup, restart=True)
            self.assertEqual(events[-2:], [('start','mosquitto'),('start','gateway')])
            self.app.verify(self.backup)

    def test_backup_rejects_container_replacement_before_publish(self):
        self.fixture()
        original = {'gateway':'a'*64, 'mosquitto':'b'*64}
        replaced = {**original, 'gateway':'c'*64}
        with patch.object(self.app, '_container_ids', side_effect=[original, replaced]):
            with self.assertRaisesRegex(ValueError, '容器已变化'):
                self.app.snapshot(self.backup)
        self.assertFalse(self.backup.exists())

    def test_verify_command_runs_without_docker_or_secret_output(self):
        self.fixture('remote')
        self.snapshot()
        import sys
        result = subprocess.run([sys.executable, self.root/'scripts/ops.py',
                                 'remote', 'verify', self.backup], env={'PATH':''},
                                capture_output=True, text=True, check=True)
        self.assertIn('备份校验通过', result.stdout)
        self.assertNotIn(self.secret, result.stdout + result.stderr)
