import contextlib
import io
import json
from pathlib import Path
import shutil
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
