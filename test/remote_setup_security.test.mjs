import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import https from 'node:https';
import net from 'node:net';

test('远程配置窗口拒绝无凭据请求并保留合法窗口', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mimivent-remote-auth-'));
  const cert = join(dir, 'cert.pem');
  const key = join(dir, 'key.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-subj', '/CN=localhost', '-days', '1'], {stdio: 'ignore'});
  const freePort = () => new Promise((resolvePort) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const port = s.address().port;
      s.close(() => resolvePort(port));
    });
  });
  const port = await freePort();
  const httpPort = await freePort();
  const password = 'test-only-remote-password-123';
  const child = spawn(process.execPath, [resolve('server.mjs')], {env: {
    ...process.env, PORT: String(port), HTTP_SETUP_PORT: String(httpPort),
    APP_SETUP_TYPE: 'remote', APP_SETUP_PAGE_ENABLED: 'false',
    MQTT_URL: 'mqtts://127.0.0.1:1', MQTT_USERNAME: 'test', MQTT_PASSWORD: password,
    TLS_CERT_FILE: cert, TLS_KEY_FILE: key, GATEWAY_DATA_DIR: dir,
  }, stdio: 'ignore'});
  const request = (path, headers = {}, body = {}) => new Promise((resolveResponse, reject) => {
    const req = https.request({host: '127.0.0.1', port, path, method: 'POST',
      rejectUnauthorized: false, headers: {'content-type': 'application/json', ...headers}}, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => resolveResponse({status: res.statusCode, body: JSON.parse(data)}));
    });
    req.on('error', reject);
    req.end(JSON.stringify(body));
  });
  try {
    let denied;
    for (let i = 0; i < 100; i++) {
      try { denied = await request('/api/v1/setup/windows'); break; }
      catch { await new Promise(resolveDelay => setTimeout(resolveDelay, 50)); }
    }
    assert.equal(denied?.status, 403);
    const opened = await request('/api/v1/setup/windows', {'x-mimivent-setup-secret': password});
    assert.equal(opened.status, 200);
    assert.equal((await request('/api/v1/setup/windows')).status, 403);
    const session = await request('/api/v1/setup/sessions', {}, {
      setupId: opened.body.setupId, setupSecret: opened.body.setupSecret,
      appInstanceId: 'a'.repeat(32),
    });
    assert.equal(session.status, 200);
  } finally {
    child.kill('SIGTERM');
    await new Promise(resolveExit => child.once('exit', resolveExit));
    rmSync(dir, {recursive: true, force: true});
  }
});
