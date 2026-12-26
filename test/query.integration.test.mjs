import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import https from 'node:https';
import net from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import mqtt from 'mqtt';
import { AuthorizationStore } from '../auth_store.mjs';

const exec = promisify(execFile);
const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const deviceId = 'a'.repeat(32);
// 设备服务凭据：Gateway 保存明文供 MQTT 使用，设备只保存摘要。
const credentialId = 'b'.repeat(32);
const serviceToken = 'c'.repeat(43);
// 手机访问凭据：由 Gateway 签发，手机持有，不接触设备服务 token。
const phoneId = 'f'.repeat(32);
let phoneToken = '';
const secondPhoneId = '9'.repeat(32);
let secondPhoneToken = '';
const container = `mimivent-query-test-${Date.now()}`;
const messages = new Map();
const readQueries = new Map();
const queryReplies = new Map();
const timeReplies = new Map();
let timeHealthSequence = 1;
let serializeQueryTest = false;
let activeDeviceQuery = false;
let activeDeviceQueryId = null;
let holdDeviceQuery = false;
let firstBlockedQuerySeenResolve;
let firstBlockedQueryRelease;
let firstBlockedQuerySeen = Promise.resolve();
let directory, gateway, device, port, containerStarted = false, gatewayEnv;
let mode = 'normal';
let logs = '';
const delay = (ms) => new Promise((done) => setTimeout(done, ms));

function request(method, path, body, headers = {}) {
  return new Promise((resolveResponse, reject) => {
    const req = https.request({
      host: '127.0.0.1', port, method, path,
      // 测试临时证书；生产 App 始终校验固定指纹。
      rejectUnauthorized: false,
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${phoneToken}`,
        'x-app-instance-id': phoneId,
        ...headers,
      },
    }, (res) => {
      let text = '';
      res.on('data', (data) => { text += data; });
      res.on('end', () => {
        try { resolveResponse({ code: res.statusCode, body: JSON.parse(text) }); }
        catch (error) { reject(error); }
      });
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

function startGateway() {
  const child = spawn(process.execPath, [join(root, 'server.mjs')], {
    cwd: root,
    env: gatewayEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (data) => { logs += data; });
  child.stderr.on('data', (data) => { logs += data; });
  return child;
}

async function waitForGateway() {
  for (let i = 0; i < 80; i++) {
    try {
      const health = await request('GET', '/healthz');
      if (health.body.mqttConnected) return;
    } catch { /* 等待启动 */ }
    await delay(100);
  }
  assert.fail(`Gateway 未就绪：${logs}`);
}

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'mimivent-query-'));
  await writeFile(join(directory, 'time-health.json'), JSON.stringify({
    schemaVersion: 1,
    sequence: timeHealthSequence,
    updatedAtUnixMs: Date.now(),
    utcMs: Date.now(),
    utcOffsetMinutes: 480,
    synchronized: true,
    syncAgeMs: 1000,
    accuracyMs: 10,
  }));
  await writeFile(join(directory, 'mosquitto.conf'), 'listener 1883\nallow_anonymous true\n');
  await exec('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-keyout', join(directory, 'key.pem'), '-out', join(directory, 'cert.pem'),
    '-subj', '/CN=localhost']);
  await exec('docker', ['run', '-d', '--name', container, '-p', '127.0.0.1::1883',
    '-v', `${directory}/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro`,
    'eclipse-mosquitto:2.0.22']);
  containerStarted = true;
  const mapping = await exec('docker', ['port', container, '1883']);
  const brokerPort = Number(mapping.stdout.trim().split(':').pop());
  const listener = net.createServer();
  await new Promise((done) => listener.listen(0, '127.0.0.1', done));
  port = listener.address().port;
  await new Promise((done) => listener.close(done));
  gatewayEnv = { ...process.env, PORT: String(port), NAS_IP: '127.0.0.1', MQTT_URL: `mqtt://127.0.0.1:${brokerPort}`,
      MQTT_USERNAME: 'test', MQTT_PASSWORD: 'test-password',
      TLS_CERT_FILE: join(directory, 'cert.pem'), TLS_KEY_FILE: join(directory, 'key.pem'),
      GATEWAY_DATA_DIR: directory,
      TIME_SYNC_HEALTH_FILE: join(directory, 'time-health.json') };
  gateway = startGateway();
  await waitForGateway();
  // 用生产授权存储 API 建立服务凭据和首个普通手机凭据。
  {
    const seed = new DatabaseSync(join(directory, 'gateway.sqlite'));
    const authorization = new AuthorizationStore(seed, directory);
    const setupWindow = authorization.openSetupWindow();
    const session = authorization.createSetupSession({
      setupId: setupWindow.setupId,
      setupSecret: setupWindow.setupSecret,
      appInstanceId: phoneId,
    });
    assert.ok(session);
    assert.equal(authorization.saveServiceCredential({
      setupId: session.setupId,
      sessionToken: session.sessionToken,
      deviceId,
      tokenId: credentialId,
      token: serviceToken,
    }), true);
    assert.ok(authorization.updateSetupStage({
      setupId: session.setupId,
      sessionToken: session.sessionToken,
      stage: 'device_committed',
    }));
    assert.ok(authorization.updateSetupStage({
      setupId: session.setupId,
      sessionToken: session.sessionToken,
      stage: 'verified',
    }));
    phoneToken = authorization.completeSetup({
      setupId: session.setupId,
      sessionToken: session.sessionToken,
    })?.appToken;
    assert.ok(phoneToken);
    const secondPhone = authorization.issueAppCredential({
      appInstanceId: secondPhoneId,
      deviceId,
      name: '集成测试手机 B',
    });
    secondPhoneToken = secondPhone?.appToken ?? '';
    assert.ok(secondPhoneToken);
    seed.close();
  }
  device = mqtt.connect(`mqtt://127.0.0.1:${brokerPort}`, { reconnectPeriod: 0 });
  await new Promise((done, reject) => {
    device.on('error', reject);
    device.on('connect', () => device.subscribe([
      `mimivent/v1/${deviceId}/command`, `mimivent/v1/${deviceId}/query`,
      `mimivent/v1/${deviceId}/query-ack`,
      `mimivent/v1/${deviceId}/time-reply`,
    ],
      { qos: 1 }, (error) => error ? reject(error) : done()));
  });
  device.on('message', async (messageTopic, bytes) => {
    if (messageTopic.endsWith('/time-reply')) {
      const reply = JSON.parse(bytes);
      timeReplies.set(reply.nonce, reply);
      return;
    }
    if (messageTopic.endsWith('/query-ack')) {
      const ack = JSON.parse(bytes);
      const response = queryReplies.get(ack.queryId);
      if (response && ack.chunkIndex === response.nextIndex) {
        response.nextIndex++;
        const chunkIndex = response.nextIndex;
        if (chunkIndex < response.chunks.length) {
          device.publish(`mimivent/v1/${deviceId}/query-reply`, JSON.stringify({
            schemaVersion: 1,
            queryId: ack.queryId,
            statusCode: response.statusCode,
            chunkIndex,
            chunkCount: response.chunks.length,
            data: response.chunks[chunkIndex],
          }), {qos: 1});
        } else if (response.ownsDeviceSlot && activeDeviceQueryId === ack.queryId) {
          activeDeviceQuery = false;
          activeDeviceQueryId = null;
        }
      }
      return;
    }
    const command = JSON.parse(bytes);
    if (messageTopic.endsWith('/query')) {
      readQueries.set(command.queryId, (readQueries.get(command.queryId) ?? 0) + 1);
      if (holdDeviceQuery) return;
      if (serializeQueryTest && activeDeviceQuery) {
        const busyBody = Buffer.from(JSON.stringify({error: 'QUERY_BUSY'}));
        const response = {
          chunks: [busyBody.toString('utf8')],
          nextIndex: 0,
          statusCode: 429,
          ownsDeviceSlot: false,
        };
        queryReplies.set(command.queryId, response);
        device.publish(`mimivent/v1/${deviceId}/query-reply`, JSON.stringify({
          schemaVersion: 1,
          queryId: command.queryId,
          statusCode: response.statusCode,
          chunkIndex: 0,
          chunkCount: 1,
          data: response.chunks[0],
        }), {qos: 1});
        return;
      }
      if (serializeQueryTest) {
        activeDeviceQuery = true;
        activeDeviceQueryId = command.queryId;
        if (readQueries.size === 1) {
          firstBlockedQuerySeenResolve?.();
          await new Promise((resolve) => { firstBlockedQueryRelease = resolve; });
        }
      }
      const body = JSON.stringify({
        deviceId: '0123456789abcdef',
        path: command.path,
        result: 'ok',
        padding: '通风数据'.repeat(70),
      });
      const bytes = Buffer.from(body, 'utf8');
      const chunks = [];
      for (let start = 0; start < bytes.length;) {
        let end = Math.min(start + 128, bytes.length);
        while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) end--;
        chunks.push(bytes.subarray(start, end).toString('utf8'));
        start = end;
      }
      queryReplies.set(command.queryId, {
        chunks,
        nextIndex: 0,
        statusCode: 200,
        ownsDeviceSlot: serializeQueryTest,
      });
      device.publish(`mimivent/v1/${deviceId}/query-reply`, JSON.stringify({
        schemaVersion: 1,
        queryId: command.queryId,
        statusCode: 200,
        chunkIndex: 0,
        chunkCount: chunks.length,
        data: chunks[0],
      }), {qos: 1});
      return;
    }
    const phases = messages.get(command.requestId) ?? [];
    phases.push(command.phase);
    messages.set(command.requestId, phases);
    const ack = (status, body, httpStatus = 200) => device.publish(`mimivent/v1/${deviceId}/ack`,
      JSON.stringify({ version: 2, requestId: command.requestId, status, httpStatus, body }),
      { qos: 1 });
    if (command.phase === 'prepare') {
      if (mode !== 'silent_prepare') ack('ready', { issuedAtMs: 123, challenge: 'd'.repeat(64) });
    } else if (mode === 'normal') {
      ack('applied', { ok: true });
    } else if (mode.startsWith('REQUEST_')) {
      ack('rejected', { error: mode }, 409);
    }
  });
}, { timeout: 30000 });

after(async () => {
  if (device) device.end(true);
  if (gateway) gateway.kill('SIGTERM');
  try { if (containerStarted) await exec('docker', ['rm', '-f', container]); }
  finally { if (directory) await rm(directory, { recursive: true, force: true }); }
});

const controlPath = `/api/v1/devices/${deviceId}/control`;
const deviceReadPath = `/api/v1/devices/${deviceId}/query`;
const statePath = `/api/v1/devices/${deviceId}/state`;
const appsPath = `/api/v1/devices/${deviceId}/apps`;
const queryPath = (id) => `/api/v1/devices/${deviceId}/requests/${id}`;
const controlBody = (id) => ({ version: 1, requestId: id,
  path: '/api/timed', body: 'mode=on' });

let stateSampledUptimeMs = 1234;
function publishSnapshot({
  retain = false,
  bootId = 'f'.repeat(16),
  seq = 42,
  sampledUptimeMs = ++stateSampledUptimeMs,
  mode = 'auto',
  serviceCredentialId = credentialId,
  serviceCandidateCredentialId,
  serviceCandidateTransactionId,
  serviceCandidateState,
} = {}) {
  return new Promise((resolve, reject) => device.publish(`mimivent/v1/${deviceId}/state`,
    JSON.stringify({ schemaVersion: 1, deviceId, bootId, seq, sampledUptimeMs,
      state: { fan: false, mode, service: {
        credentialId: serviceCredentialId,
        ...(serviceCandidateCredentialId ? {candidateCredentialId: serviceCandidateCredentialId} : {}),
        ...(serviceCandidateTransactionId ? {candidateTransactionId: serviceCandidateTransactionId} : {}),
        ...(serviceCandidateState ? {candidateState: serviceCandidateState} : {}),
      } } }),
    { qos: 1, retain }, (error) => error ? reject(error) : resolve()));
}

test('无状态快照时拒绝控制并返回 DEVICE_STATE_UNCONFIRMED + commandPublished:false', async () => {
  // 此时尚未发布该设备任何 MQTT state 快照
  const id = randomUUID();
  const res = await request('POST', controlPath, controlBody(id));
  assert.equal(res.code, 503);
  assert.equal(res.body.error, 'DEVICE_STATE_UNCONFIRMED');
  assert.equal(res.body.commandPublished, false);
  assert.equal(messages.has(id), false);
});

test('保留旧服务期间 Gateway 可核验已激活候选授权', async () => {
  const opened = await request('POST', '/api/v1/setup/windows', {});
  assert.equal(opened.code, 200);
  const session = await request('POST', '/api/v1/setup/sessions', {
    setupId: opened.body.setupId,
    setupSecret: opened.body.setupSecret,
  }, {'x-app-instance-id': phoneId});
  assert.equal(session.code, 200);
  const nextCredential = 'e'.repeat(32);
  const nextServiceToken = 'n'.repeat(43);
  const staged = await request('POST', `/api/v1/setup/sessions/${opened.body.setupId}/service`, {
    sessionToken: session.body.sessionToken,
    deviceId,
    credentialId: nextCredential,
    token: nextServiceToken,
  });
  assert.equal(staged.code, 200);
  assert.equal(staged.body.stage, 'pending_device');
  await publishSnapshot({retain: false,
    serviceCandidateCredentialId: nextCredential,
    serviceCandidateTransactionId: opened.body.setupId,
    serviceCandidateState: 'activated'});
  await delay(100);
  const verified = await request('POST', `/api/v1/setup/sessions/${opened.body.setupId}/verify`, {
    sessionToken: session.body.sessionToken,
  });
  assert.equal(verified.code, 200, JSON.stringify(verified.body));
  assert.equal(verified.body.verified, true);
});

function publishState(_legacyAuthTokens, retain = true) {
  return publishSnapshot({retain});
}

test('状态读取使用手机凭据鉴权，返回不泄漏授权摘要', async () => {
  await publishState();
  await delay(100);
  const denied = await request('GET', statePath, null,
    { authorization: `Bearer ${'d'.repeat(43)}` });
  assert.equal(denied.code, 401);
  assert.equal(denied.body.error, 'AUTH_REQUIRED');
  const wrongPhone = await request('GET', statePath, null,
    { 'x-app-instance-id': 'e'.repeat(32) });
  assert.equal(wrongPhone.code, 401);

  const response = await request('GET', statePath);
  assert.equal(response.code, 200);
  assert.equal(response.body.deviceId, deviceId);
  assert.equal(response.body.appInstanceId, phoneId);
  assert.equal(response.body.bindingState, 'active');
  assert.equal(response.body.authTokens, undefined);
  assert.equal(response.body.bootId, 'f'.repeat(16));
  assert.equal(response.body.seq, 42);
  assert.equal(response.body.fan, false);
  assert.equal(response.body.stateFreshness, 'fresh');
  const stillAuthorized = await request('GET', statePath);
  assert.equal(stillAuthorized.code, 200);
});

test('状态序号按模 2^32 拒绝旧包并接受回绕后的新包', async () => {
  const bootId = 'e'.repeat(16);
  await publishSnapshot({ bootId, seq: 0xffffffff, sampledUptimeMs: 9000, mode: 'auto' });
  await delay(80);
  let response = await request('GET', statePath);
  assert.equal(response.body.seq, 0xffffffff);

  await publishSnapshot({ bootId, seq: 0, sampledUptimeMs: 9001, mode: 'timed_off' });
  await delay(80);
  response = await request('GET', statePath);
  assert.equal(response.body.seq, 0);
  assert.equal(response.body.mode, 'timed_off');

  await publishSnapshot({ bootId, seq: 0xffffffff, sampledUptimeMs: 9002, mode: 'auto' });
  await publishSnapshot({ bootId, seq: 0x80000000, sampledUptimeMs: 9003, mode: 'auto' });
  await delay(80);
  response = await request('GET', statePath);
  assert.equal(response.body.seq, 0);
  assert.equal(response.body.mode, 'timed_off');
});

test('统计/事件只读请求经 MQTT query-reply 往返，不暴露 bearer 并限制路径', async () => {
  await publishState(undefined, false);
  await delay(100);
  const path = '/api/events?start=1793900000&end=1794000000&kind=all&limit=4';
  const response = await request('POST', deviceReadPath, {path});
  assert.equal(response.code, 200);
  assert.equal(response.body.schemaVersion, 1);
  assert.equal(response.body.deviceId, deviceId);
  assert.equal(response.body.statusCode, 200);
  assert.equal(response.body.body.deviceId, '0123456789abcdef');
  assert.equal(response.body.body.path, path);
  assert.equal(response.body.body.padding, '通风数据'.repeat(70));
  assert.equal(readQueries.size, 1);
  assert.equal((await request('POST', deviceReadPath,
    {path: '/api/settings/reset'})).code, 400);
  assert.equal(readQueries.size, 1);
});

test('设备断线时只读查询及时失败，设备恢复后可重新查询', async () => {
  await publishState(undefined, false);
  await delay(100);
  readQueries.clear();
  holdDeviceQuery = true;
  const path = '/api/stats?mode=today&limit=4';
  try {
    const pending = request('POST', deviceReadPath, {path});
    for (let i = 0; i < 40 && readQueries.size === 0; i++) await delay(50);
    assert.equal(readQueries.size, 1, '查询应已到达设备');
    device.publish(`mimivent/v1/${'1'.repeat(32)}/availability`, 'offline', {qos: 1});
    const unrelatedResult = await Promise.race([
      pending.then(() => 'settled'),
      delay(300).then(() => 'waiting'),
    ]);
    assert.equal(unrelatedResult, 'waiting', '其他设备离线不能中断本设备查询');
    device.publish(`mimivent/v1/${deviceId}/availability`, 'offline', {qos: 1, retain: false});
    const result = await Promise.race([
      pending,
      delay(2500).then(() => { throw new Error('断线后查询未及时结束'); }),
    ]);
    assert.equal(result.code, 503);
    assert.equal(result.body.error, 'DEVICE_OFFLINE');
    const stale = await request('GET', statePath);
    assert.equal(stale.code, 200);
    assert.equal(stale.body.stale, true);
    assert.equal(stale.body.stateFreshness, 'stale');
    const blockedId = randomUUID();
    const blocked = await request('POST', controlPath, controlBody(blockedId));
    assert.equal(blocked.code, 503);
    assert.equal(blocked.body.error, 'DEVICE_OFFLINE');
    assert.equal(blocked.body.commandPublished, false);
    assert.equal(messages.has(blockedId), false);
    holdDeviceQuery = false;
    device.publish(`mimivent/v1/${deviceId}/availability`, 'online', {qos: 1, retain: false});
    const stillOffline = await request('POST', deviceReadPath, {path});
    assert.equal(stillOffline.code, 503);
    assert.equal(stillOffline.body.error, 'DEVICE_OFFLINE');
    await publishSnapshot({retain: false});
    await delay(100);
    const retry = await request('POST', deviceReadPath, {path});
    assert.equal(retry.code, 200);
    assert.equal(retry.body.statusCode, 200);
  } finally {
    holdDeviceQuery = false;
  }
});

test('prepare 中收到设备离线后立即拒绝，迟到的 ready 不得发送 execute', async () => {
  mode = 'silent_prepare';
  const id = randomUUID();
  const pending = request('POST', controlPath, controlBody(id));
  for (let i = 0; i < 100 && !messages.get(id)?.includes('prepare'); i++) await delay(10);
  assert.deepEqual(messages.get(id), ['prepare']);
  device.publish(`mimivent/v1/${deviceId}/availability`, 'offline', {qos: 1, retain: false});
  const result = await pending;
  assert.equal(result.code, 503);
  assert.equal(result.body.error, 'DEVICE_OFFLINE');
  assert.equal(result.body.commandPublished, false);
  await new Promise((resolve, reject) => device.publish(
    `mimivent/v1/${deviceId}/ack`,
    JSON.stringify({version: 2, requestId: id, status: 'ready', httpStatus: 200,
      body: {issuedAtMs: 123, challenge: 'd'.repeat(64)}}),
    {qos: 1, retain: false}, (error) => error ? reject(error) : resolve()));
  await delay(80);
  assert.deepEqual(messages.get(id), ['prepare']);
  mode = 'normal';
});

test('设备上报的服务凭据与 Gateway 不一致时在 MQTT 查询前明确拒绝', async () => {
  await publishSnapshot({retain: false, serviceCredentialId: 'd'.repeat(32)});
  await delay(100);
  readQueries.clear();
  const response = await request('POST', deviceReadPath,
    {path: '/api/stats?mode=today&limit=4'});
  assert.equal(response.code, 409);
  assert.equal(response.body.error, 'SERVICE_CREDENTIAL_MISMATCH');
  assert.equal(readQueries.size, 0);
});

test('同一设备的并发手机查询由 Gateway 串行化，避免固件单查询槽冲突', async () => {
  await publishState(undefined, false);
  await delay(100);
  readQueries.clear();
  serializeQueryTest = true;
  activeDeviceQuery = false;
  activeDeviceQueryId = null;
  firstBlockedQuerySeen = new Promise((resolve) => {
    firstBlockedQuerySeenResolve = resolve;
  });

  const path = '/api/stats?mode=today&limit=4';
  const firstRequest = request('POST', deviceReadPath, {path});
  const safetyTimer = setTimeout(() => firstBlockedQueryRelease?.(), 5000);
  try {
    await Promise.race([
      firstBlockedQuerySeen,
      delay(2000).then(() => { throw new Error('第一条查询未到达模拟设备'); }),
    ]);
    const secondRequest = request('POST', deviceReadPath, {path}, {
      authorization: `Bearer ${secondPhoneToken}`,
      'x-app-instance-id': secondPhoneId,
    });
    await delay(100);
    assert.equal(readQueries.size, 1,
      '第二条查询应留在 Gateway 队列，不能与第一条同时到达单槽固件');

    firstBlockedQueryRelease?.();
    const [first, second] = await Promise.all([firstRequest, secondRequest]);
    assert.equal(first.code, 200);
    assert.equal(first.body.statusCode, 200);
    assert.equal(second.code, 200);
    assert.equal(second.body.statusCode, 200);
    assert.equal(readQueries.size, 2);
  } finally {
    clearTimeout(safetyTimer);
    firstBlockedQueryRelease?.();
    serializeQueryTest = false;
    activeDeviceQuery = false;
    activeDeviceQueryId = null;
    firstBlockedQuerySeenResolve = null;
    firstBlockedQueryRelease = null;
  }
});

test('所有已加入手机都能生成邀请并管理手机凭据', async () => {
  const memberList = await request('GET', appsPath);
  assert.equal(memberList.code, 200);
  assert.equal(memberList.body.currentAppInstanceId, phoneId);
  assert.equal(memberList.body.currentRole, 'control');
  assert.equal(memberList.body.apps.length, 2);
  assert.ok(memberList.body.apps.every((app) => app.role === 'control'));
  assert.ok(memberList.body.apps.every((app) => app.appToken === undefined));

  const controlHeaders = {
    authorization: `Bearer ${secondPhoneToken}`,
    'x-app-instance-id': secondPhoneId,
  };
  const controlList = await request('GET', appsPath, null, controlHeaders);
  assert.equal(controlList.code, 200);
  assert.equal(controlList.body.currentRole, 'control');
  const invite = await request('POST', appsPath, {}, controlHeaders);
  assert.equal(invite.code, 200);
  assert.equal(typeof invite.body.inviteCode, 'string');

  const revoked = await request('DELETE', `${appsPath}/${phoneId}`, null, controlHeaders);
  assert.equal(revoked.code, 200);
  assert.equal(revoked.body.revoked, true);
  const denied = await request('GET', statePath);
  assert.equal(denied.code, 401);
});

test('NAS 只在时间健康文件新鲜且已同步时响应 MQTT 校时', async () => {
  const nonce = 'd'.repeat(32);
  const sentAt = Date.now();
  device.publish(`mimivent/v1/${deviceId}/time-request`, JSON.stringify({
    schemaVersion: 1,
    nonce,
    sentUptimeMs: 1234,
  }), {qos: 1, retain: false});
  for (let i = 0; i < 30 && !timeReplies.has(nonce); i++) await delay(50);
  const available = timeReplies.get(nonce);
  assert.equal(available?.status, 'available');
  assert.equal(available?.nonce, nonce);
  assert.equal(Object.hasOwn(available ?? {}, 'utcOffsetMinutes'), false);
  assert.ok(Math.abs(available.utcMs - sentAt) < 5000);

  timeHealthSequence++;
  await writeFile(join(directory, 'time-health.json'), JSON.stringify({
    schemaVersion: 1,
    sequence: timeHealthSequence,
    updatedAtUnixMs: Date.now(),
    utcMs: Date.now(),
    utcOffsetMinutes: 480,
    synchronized: false,
    syncAgeMs: 1000,
    accuracyMs: 10,
  }));
  const unavailableNonce = 'e'.repeat(32);
  device.publish(`mimivent/v1/${deviceId}/time-request`, JSON.stringify({
    schemaVersion: 1,
    nonce: unavailableNonce,
    sentUptimeMs: 2345,
  }), {qos: 1, retain: false});
  for (let i = 0; i < 30 && !timeReplies.has(unavailableNonce); i++) await delay(50);
  assert.equal(timeReplies.get(unavailableNonce)?.status, 'unavailable');
  assert.equal(timeReplies.get(unavailableNonce)?.reason, 'host_clock_unsynchronized');
});

test('撤销手机凭据后立即失去读取权限', async () => {
  const revoke = new DatabaseSync(join(directory, 'gateway.sqlite'));
  revoke.prepare('UPDATE app_credentials SET revoked_at = ? WHERE device_id = ? AND app_instance_id = ?')
    .run(Date.now(), deviceId, phoneId);
  revoke.close();
  const response = await request('GET', statePath);
  assert.equal(response.code, 401);
  assert.equal(response.body.error, 'AUTH_REQUIRED');
  // 恢复凭据，避免影响后续用例。
  const restore = new DatabaseSync(join(directory, 'gateway.sqlite'));
  restore.prepare('UPDATE app_credentials SET revoked_at = NULL WHERE device_id = ? AND app_instance_id = ?')
    .run(deviceId, phoneId);
  restore.close();
});

test('并发去重后的成功结果可查询，查询不会重新发送控制', async () => {
  const id = randomUUID();
  const responses = await Promise.all([
    request('POST', controlPath, controlBody(id)), request('POST', controlPath, controlBody(id)),
  ]);
  assert.ok(responses.every((res) => res.code === 200 && res.body.httpStatus === 200));
  const result = await request('GET', queryPath(id));
  assert.equal(result.code, 200);
  assert.equal(result.body.status, 'applied');
  assert.deepEqual(messages.get(id), ['prepare', 'execute']);
});

test('设置更新仍经过 NAS MQTT 两阶段控制通道', async () => {
  const id = randomUUID();
  const result = await request('POST', controlPath, {
    ...controlBody(id),
    path: '/api/settings',
    body: 'profile=production&startupCooldownMs=1000&leaveConfirmMs=0&autoExhaustMs=300000&manualExhaustMs=180000&pauseMs=600000',
  });
  assert.equal(result.code, 200);
  assert.equal(result.body.httpStatus, 200);
  assert.deepEqual(messages.get(id), ['prepare', 'execute']);
});

test('查询拒绝无效手机凭据和未知请求', async () => {
  const id = randomUUID();
  await request('POST', controlPath, controlBody(id));
  assert.equal((await request('GET', queryPath(id), null,
    { authorization: `Bearer ${'x'.repeat(43)}` })).code, 401);
  assert.equal((await request('GET', queryPath(id), null,
    { 'x-app-instance-id': 'e'.repeat(32) })).code, 401);
  assert.equal((await request('GET', queryPath(id), null, { authorization: '' })).code, 401);
  assert.equal((await request('GET', queryPath(randomUUID()))).code, 404);
  assert.equal((await request('GET', queryPath(id))).code, 200);
  assert.deepEqual(messages.get(id), ['prepare', 'execute']);
});

test('等待执行结果可查 pending，超时后不伪造 applied', { timeout: 10000 }, async () => {
  mode = 'silent';
  const id = randomUUID();
  const response = request('POST', controlPath, controlBody(id));
  for (let i = 0; i < 100 && !messages.get(id)?.includes('execute'); i++) await delay(10);
  assert.ok(messages.get(id)?.includes('execute'));
  const pending = await request('GET', queryPath(id));
  assert.equal(pending.code, 200);
  assert.equal(pending.body.status, 'pending');
  const result = await response;
  assert.equal(result.code, 504);
  assert.equal(result.body.commandPublished, true);
  assert.match(logs, new RegExp(`requestId=${id} phase=execute error=DEVICE_ACK_TIMEOUT`));
  assert.equal((await request('GET', queryPath(id))).code, 404);
  assert.deepEqual(messages.get(id), ['prepare', 'execute']);
  const retry = await request('POST', controlPath, controlBody(id));
  assert.equal(retry.code, 504);
  assert.equal(retry.body.error, 'DEVICE_ACK_TIMEOUT');
  assert.equal(retry.body.commandPublished, true);
  const conflict = await request('POST', controlPath, {...controlBody(id), body: 'mode=off'});
  assert.equal(conflict.code, 409);
  assert.equal(conflict.body.error, 'REQUEST_ID_CONFLICT');
  assert.equal(conflict.body.commandPublished, true);
  await new Promise((resolve, reject) => device.publish(
    `mimivent/v1/${deviceId}/ack`,
    JSON.stringify({version: 2, requestId: id, status: 'ready', httpStatus: 200,
      body: {issuedAtMs: 123, challenge: 'd'.repeat(64)}}),
    {qos: 1, retain: false}, (error) => error ? reject(error) : resolve()));
  await new Promise((resolve, reject) => device.publish(
    `mimivent/v1/${deviceId}/ack`,
    JSON.stringify({version: 2, requestId: id, status: 'applied', httpStatus: 200, body: {ok: true}}),
    {qos: 1, retain: false}, (error) => error ? reject(error) : resolve()));
  let reconciledQuery;
  for (let attempt = 0; attempt < 100; attempt++) {
    reconciledQuery = await request('GET', queryPath(id));
    if (reconciledQuery.code === 200) break;
    await delay(10);
  }
  assert.equal(reconciledQuery.code, 200);
  assert.equal(reconciledQuery.body.status, 'applied');
  assert.equal(reconciledQuery.body.httpStatus, 200);
  const reconciled = await request('POST', controlPath, controlBody(id));
  assert.equal(reconciled.code, 200);
  assert.equal(reconciled.body.httpStatus, 200);
  assert.deepEqual(reconciled.body.body, {ok: true});
  assert.deepEqual(messages.get(id), ['prepare', 'execute']);
});

test('同一设备已有控制在途时拒绝不同 requestId 且不发布第二条命令', async () => {
  mode = 'silent';
  const firstId = randomUUID();
  const secondId = randomUUID();
  const firstResponse = request('POST', controlPath, controlBody(firstId));
  for (let i = 0; i < 100 && !messages.get(firstId)?.includes('execute'); i++) await delay(10);
  assert.ok(messages.get(firstId)?.includes('execute'));

  const second = await request('POST', controlPath, controlBody(secondId));
  const ack = JSON.stringify({ version: 2, requestId: firstId,
    status: 'applied', httpStatus: 200, body: { ok: true } });
  await new Promise((resolve, reject) => device.publish(
    `mimivent/v1/${deviceId}/ack`, ack, { qos: 1 },
    (error) => error ? reject(error) : resolve()));
  const first = await firstResponse;

  assert.equal(second.code, 409);
  assert.equal(second.body.error, 'DEVICE_CONTROL_BUSY');
  assert.equal(second.body.commandPublished, false);
  assert.equal(messages.has(secondId), false);
  assert.equal(first.code, 200);
  mode = 'normal';
});

for (const error of ['REQUEST_BODY_UNKNOWN', 'REQUEST_UNKNOWN', 'REQUEST_IN_PROGRESS']) {
  test(`${error} 保持执行结果未知，迟到 ACK 不覆盖、不重发`, async () => {
    mode = error;
    const id = randomUUID();
    const result = await request('POST', controlPath, controlBody(id));
    assert.equal(result.code, 504);
    assert.equal(result.body.error, error);
    assert.equal(result.body.commandPublished, true);
    await new Promise((resolve, reject) => device.publish(
      `mimivent/v1/${deviceId}/ack`,
      JSON.stringify({version: 2, requestId: id, status: 'applied', httpStatus: 200, body: {ok: true}}),
      {qos: 1, retain: false}, (err) => err ? reject(err) : resolve()));
    await delay(80);
    assert.equal((await request('GET', queryPath(id))).code, 404);
    assert.deepEqual(await request('POST', controlPath, controlBody(id)), result);
    assert.deepEqual(messages.get(id), ['prepare', 'execute']);
  });
}

test('网关运行期间同 ID 改正文必须冲突', async () => {
  mode = 'normal';
  const id = randomUUID();
  await request('POST', controlPath, controlBody(id));
  const result = await request('POST', controlPath, { ...controlBody(id), body: 'mode=off' });
  assert.equal(result.code, 409);
  assert.deepEqual(messages.get(id), ['prepare', 'execute']);
});

test('Gateway 重启后从 SQLite 恢复最后状态，并将其标记为过期快照', async () => {
  await publishState();
  await delay(100);
  const live = await request('GET', statePath);
  assert.equal(live.code, 200);
  assert.equal(live.body.stateFreshness, 'fresh');

  // 删除 Broker retained 副本，确保重启后的状态只能来自 Gateway 持久层。
  await new Promise((resolve, reject) => device.publish(
    `mimivent/v1/${deviceId}/state`, '', { qos: 1, retain: true },
    (error) => error ? reject(error) : resolve()));
  await publishState(undefined, false);
  await delay(100);

  const oldGateway = gateway;
  await new Promise((resolve) => {
    oldGateway.once('exit', resolve);
    oldGateway.kill('SIGTERM');
  });
  gateway = startGateway();
  await waitForGateway();

  const restored = await request('GET', statePath);
  assert.equal(restored.code, 200);
  assert.equal(restored.body.stale, true);
  assert.equal(restored.body.stateFreshness, 'cached_unconfirmed');
  assert.equal(restored.body.authTokens, undefined);

  // Gateway 重启后的 SQLite 快照只供标 stale 的缓存读取；设备新启动周期
  // 发来的实时包必须能替换它，否则状态会永久停留在旧 bootId。
  await publishSnapshot({
    bootId: '1'.repeat(16),
    seq: 0,
    sampledUptimeMs: 1,
    mode: 'armed',
  });
  await delay(100);
  const recovered = await request('GET', statePath);
  assert.equal(recovered.code, 200);
  assert.equal(recovered.body.stateFreshness, 'fresh');
  assert.equal(recovered.body.bootId, '1'.repeat(16));
  assert.equal(recovered.body.mode, 'armed');

  const db = new DatabaseSync(join(directory, 'gateway.sqlite'));
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 1);
  // 授权表由 AuthorizationStore 初始化；Gateway 自有表由 user_version=1 管理。
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((row) => row.name);
  assert.ok(tables.includes('service_credentials'));
  assert.ok(tables.includes('app_credentials'));
  assert.ok(tables.includes('setup_sessions'));
  const snapshot = db.prepare('SELECT payload FROM state_snapshots WHERE device_id = ?')
    .get(deviceId);
  assert.ok(snapshot);
  assert.equal(JSON.parse(snapshot.payload).state.authTokens, undefined);
  db.close();
});

test('重启保留快照拦截新控制并返回 DEVICE_STATE_UNCONFIRMED + commandPublished:false，同时 REQUEST_ID_CONFLICT 不返回 false', async () => {
  // 重启 Gateway 使内存 state 仅保留从 SQLite 恢复的 cached_unconfirmed 快照（retained: true）。
  const prevGateway = gateway;
  await new Promise((resolve) => {
    prevGateway.once('exit', resolve);
    prevGateway.kill('SIGTERM');
  });
  gateway = startGateway();
  await waitForGateway();

  const blockedId = randomUUID();
  const blocked = await request('POST', controlPath, controlBody(blockedId));
  assert.equal(blocked.code, 503);
  assert.equal(blocked.body.error, 'DEVICE_STATE_UNCONFIRMED');
  assert.equal(blocked.body.commandPublished, false);
  assert.equal(messages.has(blockedId), false);

  // 发布实时状态后恢复在线。
  await publishSnapshot({ bootId: '1'.repeat(16), seq: 1, sampledUptimeMs: 20, mode: 'armed' });
  await delay(100);

  // 在途 pending 阶段遇到同 ID 改正文：绝不能返回 commandPublished: false。
  mode = 'silent';
  const conflictId = randomUUID();
  const inFlight = request('POST', controlPath, controlBody(conflictId));
  for (let i = 0; i < 100 && !messages.get(conflictId)?.includes('execute'); i++) await delay(10);
  const conflictInFlight = await request('POST', controlPath, { ...controlBody(conflictId), body: 'mode=off' });
  assert.equal(conflictInFlight.code, 409);
  assert.equal(conflictInFlight.body.error, 'REQUEST_ID_CONFLICT');
  assert.equal(conflictInFlight.body.commandPublished, true);

  await new Promise((resolve, reject) => device.publish(
    `mimivent/v1/${deviceId}/ack`,
    JSON.stringify({ version: 2, requestId: conflictId, status: 'applied', httpStatus: 200, body: { ok: true } }),
    { qos: 1 },
    (error) => error ? reject(error) : resolve()));
  const settled = await inFlight;
  assert.equal(settled.code, 200);

  const conflictCompleted = await request('POST', controlPath, { ...controlBody(conflictId), body: 'mode=off' });
  assert.equal(conflictCompleted.code, 409);
  assert.equal(conflictCompleted.body.error, 'REQUEST_ID_CONFLICT');
  assert.equal(conflictCompleted.body.commandPublished, true);
  mode = 'normal';
});

test('三阶段重置按命令所处阶段区分响应并废止未完成配置会话', async () => {
  // 1) prepare 阶段被重置中断 -> DEVICE_AUTH_RESET + commandPublished: false
  mode = 'silent_prepare';
  const prepId = randomUUID();
  const resetRequestId = randomUUID();
  const receiptPath = `/api/v1/devices/${deviceId}/reset-receipts/${resetRequestId}`;
  assert.equal((await request('GET', receiptPath)).code, 404);
  const prepPromise = request('POST', controlPath, controlBody(prepId));
  for (let i = 0; i < 100 && !messages.get(prepId)?.includes('prepare'); i++) await delay(10);
  const resetResp1 = await request('POST', `/api/v1/devices/${deviceId.toUpperCase()}/reset`, {}, {'x-reset-request-id': resetRequestId});
  assert.equal(resetResp1.code, 200);
  assert.equal(resetResp1.body.reset, true);
  const prepSettled = await prepPromise;
  assert.equal(prepSettled.code, 409);
  assert.equal(prepSettled.body.error, 'DEVICE_AUTH_RESET');
  assert.equal(prepSettled.body.commandPublished, false);
  assert.equal((await request('GET', statePath)).code, 401);
  // 旧接口不能把 401 解释为成功；新的只读回执可独立确认已提交结果。
  const lostReceiptRetry = await request('POST', `/api/v1/devices/${deviceId}/reset`, {});
  assert.equal(lostReceiptRetry.code, 401);
  assert.deepEqual(await request('GET', receiptPath), {code: 200, body: {reset: true}});
  assert.equal((await request('GET', receiptPath, undefined, {authorization: `Bearer ${'x'.repeat(43)}`})).code, 401);
  await new Promise((resolve) => { gateway.once('exit', resolve); gateway.kill('SIGTERM'); });
  gateway = startGateway();
  await waitForGateway();
  assert.deepEqual(await request('GET', receiptPath), {code: 200, body: {reset: true}});

  // 验证未完成 setup_sessions 已被强制标记 failed
  const db = new DatabaseSync(join(directory, 'gateway.sqlite'));
  const nonTerminal = db.prepare(
    "SELECT COUNT(*) AS c FROM setup_sessions WHERE device_id=? AND stage NOT IN ('completed','cancelled','failed')"
  ).get(deviceId);
  assert.equal(nonTerminal.c, 0);

  // 重新建立凭据后验证 execute 阶段被重置中断 -> 504 DEVICE_AUTH_RESET_RESULT_UNKNOWN + commandPublished: true
  const auth2 = new AuthorizationStore(db, directory);
  const w2 = auth2.openSetupWindow();
  const s2 = auth2.createSetupSession({ setupId: w2.setupId, setupSecret: w2.setupSecret, appInstanceId: phoneId });
  assert.ok(auth2.saveServiceCredential({ setupId: s2.setupId, sessionToken: s2.sessionToken, deviceId, tokenId: credentialId, token: serviceToken }));
  assert.ok(auth2.updateSetupStage({ setupId: s2.setupId, sessionToken: s2.sessionToken, stage: 'device_committed' }));
  assert.ok(auth2.updateSetupStage({ setupId: s2.setupId, sessionToken: s2.sessionToken, stage: 'verified' }));
  const c2 = auth2.completeSetup({ setupId: s2.setupId, sessionToken: s2.sessionToken });
  phoneToken = c2.appToken;
  db.close();

  await publishSnapshot({ bootId: '1'.repeat(16), seq: 2, sampledUptimeMs: 30, mode: 'armed' });
  await delay(100);
  mode = 'silent';
  const execId = randomUUID();
  const execPromise = request('POST', controlPath, controlBody(execId));
  for (let i = 0; i < 100 && !messages.get(execId)?.includes('execute'); i++) await delay(10);
  const resetResp2 = await request('POST', `/api/v1/devices/${deviceId}/reset`, {});
  assert.equal(resetResp2.code, 200);
  const execSettled = await execPromise;
  assert.equal(execSettled.code, 504);
  assert.equal(execSettled.body.error, 'DEVICE_AUTH_RESET_RESULT_UNKNOWN');
  assert.equal(execSettled.body.commandPublished, true);

  // 重建凭据验证：原请求已进入 execute 时，相同编号同正文/不同正文重试与 reset 并发交错，绝不能返回 commandPublished: false
  const db3 = new DatabaseSync(join(directory, 'gateway.sqlite'));
  const auth3 = new AuthorizationStore(db3, directory);
  const w3 = auth3.openSetupWindow();
  const s3 = auth3.createSetupSession({ setupId: w3.setupId, setupSecret: w3.setupSecret, appInstanceId: phoneId });
  assert.ok(auth3.saveServiceCredential({ setupId: s3.setupId, sessionToken: s3.sessionToken, deviceId, tokenId: credentialId, token: serviceToken }));
  assert.ok(auth3.updateSetupStage({ setupId: s3.setupId, sessionToken: s3.sessionToken, stage: 'device_committed' }));
  assert.ok(auth3.updateSetupStage({ setupId: s3.setupId, sessionToken: s3.sessionToken, stage: 'verified' }));
  const c3 = auth3.completeSetup({ setupId: s3.setupId, sessionToken: s3.sessionToken });
  phoneToken = c3.appToken;
  db3.close();

  await publishSnapshot({ bootId: '1'.repeat(16), seq: 3, sampledUptimeMs: 40, mode: 'armed' });
  await delay(100);
  const interleaveId = randomUUID();
  const primaryExec = request('POST', controlPath, controlBody(interleaveId));
  for (let i = 0; i < 100 && !messages.get(interleaveId)?.includes('execute'); i++) await delay(10);
  const [primarySettled, retrySameSettled, retryDiffSettled, resetSettled] = await Promise.all([
    primaryExec,
    request('POST', controlPath, controlBody(interleaveId)),
    request('POST', controlPath, { ...controlBody(interleaveId), body: 'mode=off' }),
    request('POST', `/api/v1/devices/${deviceId}/reset`, {}),
  ]);
  assert.equal(resetSettled.code, 200);
  assert.equal(primarySettled.code, 504);
  assert.equal(primarySettled.body.error, 'DEVICE_AUTH_RESET_RESULT_UNKNOWN');
  assert.equal(primarySettled.body.commandPublished, true);
  assert.notEqual(retrySameSettled.body.commandPublished, false);
  assert.notEqual(retryDiffSettled.body.commandPublished, false);

  // 重建凭据并验证：execute 已发出 → 重置 DB 事务失败回滚 → 原授权恢复下同 ID 重试绝不重发命令
  const db4 = new DatabaseSync(join(directory, 'gateway.sqlite'));
  const auth4 = new AuthorizationStore(db4, directory);
  const w4 = auth4.openSetupWindow();
  const s4 = auth4.createSetupSession({ setupId: w4.setupId, setupSecret: w4.setupSecret, appInstanceId: phoneId });
  assert.ok(auth4.saveServiceCredential({ setupId: s4.setupId, sessionToken: s4.sessionToken, deviceId, tokenId: credentialId, token: serviceToken }));
  assert.ok(auth4.updateSetupStage({ setupId: s4.setupId, sessionToken: s4.sessionToken, stage: 'device_committed' }));
  assert.ok(auth4.updateSetupStage({ setupId: s4.setupId, sessionToken: s4.sessionToken, stage: 'verified' }));
  const c4 = auth4.completeSetup({ setupId: s4.setupId, sessionToken: s4.sessionToken });
  phoneToken = c4.appToken;

  await publishSnapshot({ bootId: '1'.repeat(16), seq: 4, sampledUptimeMs: 50, mode: 'armed' });
  await delay(100);
  const failResetExecId = randomUUID();
  const failResetPrimary = request('POST', controlPath, controlBody(failResetExecId));
  for (let i = 0; i < 100 && !messages.get(failResetExecId)?.includes('execute'); i++) await delay(10);

  // 通过 SQLite TRIGGER 注入 commitResetDb() 事务失败
  db4.exec(`
    CREATE TRIGGER test_fail_device_reset
    BEFORE DELETE ON app_credentials
    WHEN OLD.device_id = '${deviceId}'
    BEGIN
      SELECT RAISE(ABORT, 'INJECTED_RESET_DB_FAILURE');
    END;
  `);
  const failedResetResp = await request('POST', `/api/v1/devices/${deviceId}/reset`, {});
  assert.equal(failedResetResp.code, 500);
  assert.equal(failedResetResp.body.error, 'RESET_FAILED');
  db4.exec('DROP TRIGGER IF EXISTS test_fail_device_reset');
  db4.close();

  const failedPrimarySettled = await failResetPrimary;
  assert.equal(failedPrimarySettled.code, 504);
  assert.equal(failedPrimarySettled.body.error, 'DEVICE_AUTH_RESET_RESULT_UNKNOWN');
  assert.equal(failedPrimarySettled.body.commandPublished, true);

  // 事务失败回滚后原手机仍可访问，但同一 requestId 同正文/改正文重试不得重发 prepare/execute
  const retryAfterFailedSame = await request('POST', controlPath, controlBody(failResetExecId));
  assert.equal(retryAfterFailedSame.code, 504);
  assert.equal(retryAfterFailedSame.body.error, 'DEVICE_AUTH_RESET_RESULT_UNKNOWN');
  assert.equal(retryAfterFailedSame.body.commandPublished, true);

  const retryAfterFailedConflict = await request('POST', controlPath, { ...controlBody(failResetExecId), body: 'mode=off' });
  assert.equal(retryAfterFailedConflict.code, 409);
  assert.equal(retryAfterFailedConflict.body.error, 'REQUEST_ID_CONFLICT');
  assert.equal(retryAfterFailedConflict.body.commandPublished, true);
  assert.deepEqual(messages.get(failResetExecId), ['prepare', 'execute']);

  // 重置失败后若 Gateway 发生重启：内存 resettingUncertainRequests 消失，原授权恢复且查询该 requestId 返回 404 UNKNOWN（不伪造 commandPublished: false），App 端按 unknown 继续保留 pending 兜底。
  const prevGwBeforeRestart = gateway;
  await new Promise((resolve) => {
    prevGwBeforeRestart.once('exit', resolve);
    prevGwBeforeRestart.kill('SIGTERM');
  });
  gateway = startGateway();
  await waitForGateway();
  const stateAfterFailedRestart = await request('GET', statePath);
  assert.equal(stateAfterFailedRestart.code, 200);
  const queryAfterFailedRestart = await request('GET', `/api/v1/devices/${deviceId}/requests/${failResetExecId}`);
  assert.equal(queryAfterFailedRestart.code, 404);
  assert.equal(queryAfterFailedRestart.body.error, 'UNKNOWN');
  assert.equal(queryAfterFailedRestart.body.commandPublished, undefined);

  mode = 'normal';
});
