#!/usr/bin/env python3
"""MimiVent 单机 Compose 部署。凭据只交给 Compose，不回显配置或原始日志。"""
import argparse
from contextlib import contextmanager
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(args, error, cwd=None, env=None):
    result = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    require(result.returncode == 0, error)
    return result.stdout


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1048576), b''):
            h.update(block)
    return h.hexdigest()


def inventory(root, state=None):
    files = {}
    for path in sorted(root.rglob('*')):
        require(not path.is_symlink(), '目录包含软链接，请先处理为独立文件')
        if not path.is_dir():
            require(path.is_file(), '不支持特殊文件')
            name = str(path.relative_to(root))
            files[name] = state[name]['sha256'] if state and name in state else digest(path)
    return files


def state_inventory(root, names):
    # 空目录、属主和权限也影响容器能否打开数据库及证书。
    entries = {}
    for name in names:
        path = root / name
        require(path.resolve() == path, '运行数据含软链接')
        for item in (path, *sorted(path.rglob('*'))):
            require(not item.is_symlink(), '运行数据含软链接')
            info = item.stat()
            require(item.is_file() or item.is_dir(), '运行数据含特殊文件')
            entries[str(item.relative_to(root))] = {
                'uid': info.st_uid, 'gid': info.st_gid, 'mode': info.st_mode & 0o7777,
                'sha256': None if item.is_dir() else digest(item),
            }
    return entries


def docker_env():
    # Compose 查询和后续容器操作必须使用相同的 Docker 环境。
    return {k: v for k, v in os.environ.items() if k in ('HOME', 'PATH', 'DOCKER_CONFIG', 'TMPDIR')}


@contextmanager
def maintenance(root):
    # 对部署目录本身加锁，不在生产目录落锁文件。
    import fcntl
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError('已有冷备任务，请等待完成') from exc
        yield
    finally:
        os.close(fd)


def copy_item(src, dest):
    require(not src.is_symlink(), '不能复制软链接')
    require(src.exists(), '缺少文件或目录：' + src.name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        dest.mkdir()
        for child in src.iterdir():
            copy_item(child, dest / child.name)
    else:
        require(src.is_file(), '缺少文件或遇到特殊文件')
        shutil.copyfile(src, dest)
    info = src.stat()
    if os.geteuid() == 0:
        os.chown(dest, info.st_uid, info.st_gid)
    else:
        require(info.st_uid == dest.stat().st_uid and info.st_gid == dest.stat().st_gid,
                '文件属主不一致，请使用有权保留 UID/GID 的本机管理员账号')
    shutil.copystat(src, dest)


def publish(dest, build):
    # 使用新目录，失败时只清理由本次调用生成的临时文件。
    require(not dest.exists() and not dest.is_symlink(), '目标已存在，拒绝覆盖')
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='.mimivent-') as tmp:
        stage = Path(tmp) / 'stage'
        stage.mkdir(mode=0o700)
        build(stage)
        require(not dest.exists(), '目标目录已出现，停止操作')
        stage.rename(dest)


def certificate(cert, key, host, nas=False):
    def openssl(*args):
        return run(['openssl', *args], '证书、域名、有效期或私钥检查失败：' + cert.name)
    public = openssl('x509', '-in', cert, '-pubkey', '-noout')
    require(public == openssl('pkey', '-in', key, '-passin', 'pass:', '-pubout'),
            '证书和私钥不匹配')
    run(['openssl', 'x509', '-in', cert, '-checkend', '0', '-noout'],
        cert.name + ' 已过期或无法读取，请核对证书及 App 指纹')
    match = openssl('x509', '-in', cert, '-noout', '-checkip' if nas else '-checkhost', host)
    require(b'does match' in match, '证书与访问地址不匹配')
    print(cert.name, openssl('x509', '-in', cert, '-enddate', '-noout').decode().strip())


def check_tcp_port(address, port):
    # 恢复后旧连接可处于 TIME_WAIT。允许地址复用，但仍要验证独占监听。
    with socket.socket() as sock:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, port))
            sock.listen(1)
        except OSError as e:
            raise ValueError(f'无法绑定 {address}:{port}，请检查地址、端口占用和权限') from e


def health(host, port, cert):
    # 与 App 一样仅接受当前部署的证书，不使用系统代理。
    context = ssl.create_default_context(cafile=str(cert))
    context.verify_flags |= getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0)
    conn = http.client.HTTPSConnection(host, port, context=context, timeout=4)
    try:
        conn.connect()
        leaf = run(['openssl', 'x509', '-in', cert, '-outform', 'DER'], '证书读取失败')
        require(conn.sock.getpeercert(True) == leaf, '当前运行的证书与部署目录不符')
        conn.request('GET', '/healthz')
        response = conn.getresponse()
        require(response.status == 200, '健康接口未返回 200')
        data = json.loads(response.read(4096))
        require(isinstance(data, dict) and data.get('ok') is True, 'Gateway 未就绪')
        require(data.get('mqttConnected') is True, 'Broker 未连接，请检查账号、证书和网络')
        require(data.get('timeSyncReady') is True, '时钟未就绪，请检查时间健康服务')
    finally:
        conn.close()


class Deployment:
    def __init__(self, root, mode, project=None):
        self.root = root.resolve()
        self.mode = mode
        self.nas = mode == 'nas'
        self.env = '.env' if self.nas else '.env.remote'
        self.file = 'compose.yaml' if self.nas else 'compose.remote.yaml'
        self.broker = 'mosquitto' if self.nas else 'remote'
        prefix = '' if self.nas else 'remote-'
        self.state = [self.env, 'tls', self.broker, 'data/' + prefix + 'gateway',
                      'data/' + prefix + 'mosquitto']
        self.code = [self.file, 'Dockerfile', '.dockerignore', 'package.json',
                     'package-lock.json', 'server.mjs', 'auth_store.mjs',
                     'reset_control_guard.mjs', 'app_setup.mjs', 'print-app-config.mjs',
                     'scripts', 'systemd', 'time_health_provider.py']
        self.project = project
        self.mounts = {
            'gateway': {'/app/data': self.state[-2], '/run/tls': 'tls',
                        '/run/mimivent': 'data/time-health',
                        **{'/app/'+name: name for name in (
                            'server.mjs', 'auth_store.mjs', 'reset_control_guard.mjs')}},
            'mosquitto': {'/mosquitto/data': self.state[-1],
                          '/mosquitto/log': 'logs/'+Path(self.state[-1]).name,
                          **{'/mosquitto/config/'+name: self.broker+'/'+name
                             for name in ('passwords', 'acl', 'mosquitto.conf')}}
        }
        if not self.nas:
            self.mounts['gateway']['/run/mqtt-ca/ca.pem'] = 'remote/tls/ca.pem'
            self.mounts['mosquitto']['/run/mosquitto/tls'] = 'remote/tls'


    def compose(self, *args):
        cmd = ['docker', 'compose', '--env-file', self.env, '-f', self.file]
        if self.project:
            cmd.extend(['-p', self.project])
        # 避免当前终端的同名配置覆盖所选部署目录。
        return run(cmd + list(args), 'Compose ' + args[0] + ' 失败，请检查 Docker、项目名及配置文件',
                   self.root, docker_env())

    def prepare_nas(self, dest, address, uid, gid):
        require(self.nas, 'Remote 使用现有域名证书和部署配置')
        require(os.geteuid() == 0, '首次初始化需在 Linux 主机以管理员身份分配容器目录属主')
        require(uid > 0 and gid > 0, '请指定非 root 的 Gateway UID 和 GID')
        require(self.root not in dest.parents, '新部署目录必须位于源项目之外')
        ip = ipaddress.IPv4Address(address)
        require(any(ip in ipaddress.ip_network(net) for net in
                    ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')), '请选择家庭局域网 IPv4')

        def build(stage):
            for name in self.code + ['mosquitto/acl', 'mosquitto/mosquitto.conf']:
                copy_item(self.root/name, stage/name)
            for name, owner, group in [('data/gateway', uid, gid), ('tls', uid, gid),
                                       ('data/mosquitto', 1883, 1883), ('logs/mosquitto', 1883, 1883)]:
                folder = stage/name
                folder.mkdir(parents=True, mode=0o750)
                os.chown(folder, owner, group)
            (stage/'data/time-health').mkdir()
            password = secrets.token_hex(24)
            env = stage/self.env
            env.write_text(f'NAS_IP={ip}\nGATEWAY_UID={uid}\nGATEWAY_GID={gid}\n'
                           f'MQTT_USERNAME=mimivent\nMQTT_PASSWORD={password}\n')
            env.chmod(0o600)
            tls = stage/'tls'
            run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','825',
                 '-keyout',tls/'key.pem','-out',tls/'cert.pem','-subj',f'/CN={ip}',
                 '-addext',f'subjectAltName=IP:{ip}'], '无法生成 NAS 证书')
            for name in ('cert.pem','key.pem'):
                os.chown(tls/name, uid, gid)
            (tls/'key.pem').chmod(0o600)
            pw = stage/'mosquitto/passwords'
            pw.write_text('mimivent:' + password + '\n')
            pw.chmod(0o600)
            run(['docker','run','--rm','--network','none','--user','0:0',
                 '--entrypoint','mosquitto_passwd','-v',str(stage/'mosquitto')+':/config',
                 'eclipse-mosquitto:2.0.22','-U','/config/passwords'], '生成密码文件失败，请检查 Docker 镜像')
            require(password not in pw.read_text() and pw.read_text().startswith('mimivent:$'),
                    '未生成加密的 Broker 密码文件')
            for path in (pw, stage/'mosquitto/acl'):
                os.chown(path, 1883, 1883)
                path.chmod(0o640)
        publish(dest, build)

    def check(self, ports=False):
        root = self.root
        require((root / self.env).is_file(), '缺少 ' + self.env + '，请按 README 准备部署配置')
        model = json.loads(self.compose('config', '--format', 'json'))
        services = model['services']
        gw = services['gateway']
        cfg = gw['environment']
        password = cfg['MQTT_PASSWORD']
        require(len(password) >= 24 and not password.startswith('replace-with-'), '请更换示例 MQTT 密码')
        require(cfg['MQTT_USERNAME'] == 'mimivent', '请使用默认 ACL 账号 mimivent')
        broker = root / self.broker
        require((broker/'passwords').is_file(), '缺少 Broker 密码文件，请完成账号初始化')
        require(any(line.startswith(b'mimivent:') for line in (broker / 'passwords').read_bytes().splitlines()),
                'Broker 密码文件缺少 mimivent 账号')
        host = cfg['NAS_IP' if self.nas else 'APP_SETUP_HOST']
        if self.nas:
            ip = ipaddress.IPv4Address(host)
            require(ip.is_private and not (ip.is_loopback or ip.is_unspecified or ip.is_link_local),
                    'NAS_IP 应为可达的局域网地址')
        else:
            require(cfg['APP_SETUP_PAGE_ENABLED'] == 'false', '远程首配页必须关闭')
            require(cfg['MQTT_URL'].startswith('mqtts://'), 'Remote 必须启用 MQTT TLS')
            require(cfg['MQTT_EXTERNAL_HOST'] == cfg['MQTT_TLS_SERVER_NAME'], 'Broker 域名不一致')
            require(not host.endswith('.example.net'), '请设置实际公网域名')
            tls = broker / 'tls'
            certificate(tls / 'server.pem', tls / 'server-key.pem', cfg['MQTT_EXTERNAL_HOST'])
            ca = next(v['source'] for v in gw['volumes'] if v['target'] == '/run/mqtt-ca/ca.pem')
            run(['openssl', 'verify', '-CAfile', ca, '-untrusted', tls / 'server.pem',
                 tls / 'server.pem'], 'Broker 证书链与 CA 不匹配')
        certificate(root/'tls/cert.pem', root/'tls/key.pem', host, self.nas)
        for service in services.values():
            for mount in service['volumes']:
                path = Path(mount['source'])
                require(path.is_dir() if mount['target'] in (
                    '/run/tls','/run/mimivent','/run/mosquitto/tls','/app/data',
                    '/mosquitto/data','/mosquitto/log') else path.is_file(),
                    '挂载路径缺失或类型错误：' + mount['target'])
            for mapping in service['ports']:
                address = mapping['host_ip']
                port = int(mapping['published'])
                if ports:
                    check_tcp_port(address, port)
        https = next(int(p['published']) for p in gw['ports'] if p['target'] == 8444)
        if not self.nas:
            require(https == 8444, '当前配置码使用 8444，请核对外部 Gateway 端口')
        version = json.loads((root/'package.json').read_text())['version']
        if not gw['image'].endswith(':' + version):
            print('注意：镜像标签与源码版本不一致，升级前需核实镜像和挂载代码')
        print('配置检查通过，项目', model['name'], '镜像', gw['image'])
        for name in ('server.mjs','auth_store.mjs','reset_control_guard.mjs'):
            print(name, digest(root/name))
        return host, https

    def doctor(self, wait=False):
        host, port = self.check()
        for attempt in range(10 if wait else 1):
            try:
                health(host, port, self.root/'tls/cert.pem')
                break
            except (OSError, ValueError, http.client.HTTPException):
                if not wait or attempt == 9:
                    raise
                time.sleep(2)
        print('Gateway、MQTT、时钟均已就绪')
        print(f'家庭首配：https://{host}:{port}/setup' if self.nas else
              '远程首配：在管理员终端按 README 生成二维码，不要分享原始输出')

    def containers(self, ids, stopped):
        require(len(ids) == 2, '应有两个容器，请检查项目名、缺失服务和重复实例')
        containers = json.loads(run(['docker', 'inspect', *ids], '容器检查失败', env=docker_env()))
        seen = set()
        originals = {}
        for container in containers:
            labels = container['Config']['Labels']
            service = labels['com.docker.compose.service']
            require(service in self.mounts and service not in seen, '容器服务与部署不符')
            seen.add(service)
            originals[service] = container.get('Id')
            require(labels['com.docker.compose.project.working_dir'] == str(self.root),
                    '容器部署目录与当前目录不一致')
            status = container['State']['Status']
            if stopped:
                require(status in ('exited', 'created'), '请先停止 Gateway 和 Broker，避免复制写入中的授权库')
            else:
                require(status == 'running', '存在未运行的容器，请检查后显式启动')
            actual = {}
            for mount in container['Mounts']:
                require(mount['Type'] == 'bind', '包含命名卷，需单独备份后再迁移')
                actual[mount['Destination']] = Path(mount['Source']).resolve()
            expected = {key: self.root/value for key,value in self.mounts[service].items()}
            require(actual == expected, '实际挂载与标准部署不一致，需先核对外部数据、证书与覆盖文件')
        require(seen == set(self.mounts), '容器数量异常')
        return originals

    def install(self, build):
        ids = self.compose('ps', '-aq', 'gateway', 'mosquitto').split()
        if ids:
            self.containers([v.decode() for v in ids], stopped=False)
            print('已有容器，保留现状，仅检查服务')
            self.doctor()
            return
        if not self.nas:
            require(not (self.root/'data/gateway').exists(), 'NAS 与 Remote 应分目录部署')
        if self.nas:
            require(not (self.root/'data/remote-gateway').exists(), 'NAS 与 Remote 应分目录部署')
        self.check(ports=True)
        self.compose('up', '-d', '--build' if build else '--no-build')
        self.doctor(wait=True)

    def _container_ids(self, stopped):
        ids = self.compose('ps', '-aq', 'gateway', 'mosquitto').decode().split()
        return self.containers(ids, stopped)

    def _restart_originals(self, originals):
        failed = []
        for service in ('mosquitto', 'gateway'):
            try:
                run(['docker', 'start', originals[service]], '启动失败', env=docker_env())
            except (OSError, ValueError):
                failed.append(service)
        require(not failed, '原容器启动失败，请立即核对：' + ', '.join(failed))
        require(self._container_ids(False) == originals, '重启后容器已变化，请立即核对原项目')
        self.doctor(wait=True)

    def snapshot(self, dest, restart=False):
        require(self.root not in dest.parents, '备份须放在项目目录之外')
        require(not dest.exists() and not dest.is_symlink(), '目标已存在，拒绝覆盖')
        with maintenance(self.root):
            if restart:
                self._backup_running(dest)
            else:
                self._copy_snapshot(dest, self._container_ids(True))

    def _backup_running(self, dest):
        require(not any(os.getenv(k) for k in ('DOCKER_HOST', 'DOCKER_CONTEXT')),
                '自动停启不支持 Docker 环境覆盖，请核对本机上下文')
        endpoint = run(['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
                       '无法确认 Docker 上下文', env=docker_env()).strip()
        require(endpoint.startswith(b'unix:///'), '自动停启仅支持本机 Docker 套接字')
        # 只有两个标准容器都运行时才接管停启。提前检查备份目录可写。
        with tempfile.TemporaryDirectory(dir=dest.parent, prefix='.mimivent-check-'):
            pass
        originals = self._container_ids(False)
        require(all(isinstance(v, str) and len(v) == 64 and
                    all(c in '0123456789abcdef' for c in v) for v in originals.values())
                and len(set(originals.values())) == 2, '未能确认原容器 ID')
        self.check()
        try:
            for service in ('gateway', 'mosquitto'):
                run(['docker', 'stop', originals[service]], '停止原容器失败', env=docker_env())
            require(self._container_ids(True) == originals, '停止后容器已变化，取消备份')
            self._copy_snapshot(dest, originals)
        finally:
            # 即使只停了一半、校验失败或收到 Ctrl+C，也尝试拉起原来的两个容器。
            print('正在启动原容器并复查服务', file=sys.stderr)
            try:
                self._restart_originals(originals)
            except Exception:
                print('原服务恢复未确认，请立即核对两个容器并运行 doctor。'
                      + ('备份目录已生成，请单独 verify。' if dest.exists() else '本次未生成备份。'),
                      file=sys.stderr)
                raise

    def _copy_snapshot(self, dest, originals):
        def build(stage):
            payload = stage/'payload'
            before = state_inventory(self.root, self.state)
            for name in self.code + self.state:
                src = self.root/name
                require(src.resolve() == src, '不支持间接挂载或软链接')
                copy_item(src, payload/name)
            require(state_inventory(payload, self.state) == before, '运行数据复制校验失败')
            manifest = {'version': 2, 'mode': self.mode, 'sha256': inventory(payload, before),
                        'state': before}
            (stage/'manifest.json').write_text(json.dumps(manifest, indent=2))
            require(self._container_ids(True) == originals, '备份期间容器已变化，未发布备份')
        publish(dest, build)

    def verify(self, source):
        require(not (source/'manifest.json').is_symlink(), '不接受符号链接清单')
        manifest = json.loads((source/'manifest.json').read_text())
        require(isinstance(manifest, dict) and manifest.get('version', 1) in (1, 2),
                '不支持此备份格式')
        require(manifest.get('mode') == self.mode, '备份模式不匹配')
        payload = source/'payload'
        require(payload.is_dir() and not payload.is_symlink(), '备份校验失败')
        for name in self.state + self.code:
            require((payload/name).exists(), '备份缺少必要项目：' + name)
        state = state_inventory(payload, self.state)
        require(inventory(payload, state) == manifest.get('sha256'), '备份校验失败')
        if manifest.get('version') == 2:
            require(state == manifest.get('state'), '运行数据、目录或属主权限校验失败')
        else:
            print('旧版备份仅能验证文件内容，无法确认备份时的属主和权限', file=sys.stderr)
        return manifest['sha256'], state

    def restore(self, source, dest, upgrade=False):
        require(source not in dest.parents and self.root not in dest.parents,
                '恢复目录必须独立于备份和源项目')
        hashes, state = self.verify(source)
        payload = source/'payload'
        def build(stage):
            for name in self.state:
                copy_item(payload/name, stage/name)
            for name in self.code:
                copy_item((self.root if upgrade else payload)/name, stage/name)
            (stage/'data/time-health').mkdir()
            logs = stage/'logs'/('mosquitto' if self.nas else 'remote-mosquitto')
            logs.mkdir(parents=True)
            if os.geteuid() == 0:
                os.chown(logs, 1883, 1883)
            require(state_inventory(stage, self.state) == state, '恢复后的运行数据或权限校验失败')
            if not upgrade:
                require(inventory(stage, state) == hashes, '恢复后校验失败')
        publish(dest, build)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('mode', choices=['nas','remote'])
    cli.add_argument('--project', help='已有 Compose 项目名')
    sub = cli.add_subparsers(dest='action', required=True)
    init = sub.add_parser('prepare')
    init.add_argument('dest', type=Path)
    init.add_argument('--ip', required=True)
    init.add_argument('--uid', type=int, required=True)
    init.add_argument('--gid', type=int, required=True)
    sub.add_parser('check')
    sub.add_parser('doctor')
    sub.add_parser('install').add_argument('--build', action='store_true')
    backup = sub.add_parser('backup')
    backup.add_argument('dest', type=Path)
    backup.add_argument('--restart', action='store_true', help='短暂停止两个运行中的原容器，冷备后启动并检查')
    sub.add_parser('verify').add_argument('source', type=Path)
    for action in ('restore','upgrade'):
        parser = sub.add_parser(action)
        parser.add_argument('source', type=Path)
        parser.add_argument('dest', type=Path)
    args = cli.parse_args()
    app = Deployment(Path(__file__).resolve().parents[1], args.mode, args.project)
    if hasattr(args, 'dest'):
        require(not args.dest.is_symlink(), '目标不能是软链接')
    if args.action == 'prepare':
        app.prepare_nas(args.dest.resolve(), args.ip, args.uid, args.gid)
        print('已生成独立 NAS 部署目录，未启动服务')
    elif args.action == 'backup':
        app.snapshot(args.dest.resolve(), restart=args.restart)
        print('冷备完成，原服务已恢复' if args.restart else '冷备完成，请按维护计划恢复服务')
    elif args.action == 'verify':
        app.verify(args.source.resolve())
        print('备份校验通过，未修改部署或启动容器')
    elif args.action in ('restore','upgrade'):
        app.restore(args.source.resolve(), args.dest.resolve(), args.action == 'upgrade')
        print('已生成独立目录，未启动或切换服务。请检查挂载、证书和目录权限')
    elif args.action == 'install':
        app.install(args.build)
    else:
        getattr(app, args.action)()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, StopIteration, http.client.HTTPException) as exc:
        print('检查未通过：', str(exc) if type(exc) is ValueError else type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
