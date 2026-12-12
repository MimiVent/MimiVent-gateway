import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
import crypto from 'node:crypto';
import mqtt from 'mqtt';

const deviceId = 'a'.repeat(32);
const credentialId = 'b'.repeat(32);
const serviceToken = 'c'.repeat(43);
const appInstanceId = 'd'.repeat(32);
const timeout = (promise, ms, message) => Promise.race([
  promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error(message)), ms)),
]);

let appToken = '';

const ca = fs.readFileSync(process.env.MQTT_TLS_CA_FILE);
const mqttUrl = process.env.MQTT_URL;
const mqttClient = mqtt.connect(mqttUrl, {
  username: process.env.MQTT_USERNAME,
  password: process.env.MQTT_PASSWORD,
  clientId: `mimivent-${deviceId}`,
  ca,
  servername: process.env.MQTT_TLS_SERVER_NAME,
  rejectUnauthorized: true,
  reconnectPeriod: 0,
});
const base = `mimivent/v1/${deviceId}`;
const bootId = crypto.randomBytes(8).toString('hex');
const responseBody = JSON.stringify({deviceId, target: 'remote', status: 'ok'});
const requestId = crypto.randomUUID();

const request = (method, path, body, headers = {}) => new Promise((resolve, reject) => {
  const req = https.request({
    host: '127.0.0.1', port: Number(process.env.PORT || 8444), method, path,
    rejectUnauthorized: false,
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${appToken}`,
      'x-app-instance-id': appInstanceId,
      ...headers,
    },
  }, (res) => {
    let text = '';
    res.on('data', (chunk) => { text += chunk; });
    res.on('end', () => {
      try { resolve({status: res.statusCode, body: JSON.parse(text)}); }
      catch (error) { reject(error); }
    });
  });
  req.on('error', reject);
  if (body) req.write(JSON.stringify(body));
  req.end();
});

const onMessage = (topic, bytes) => {
  const message = JSON.parse(bytes.toString());
  if (topic === `${base}/command`) {
    if (message.phase === 'prepare') {
      mqttClient.publish(`${base}/ack`, JSON.stringify({
        version: 2, requestId: message.requestId, status: 'ready', httpStatus: 200,
        body: {issuedAtMs: 123, challenge: 'e'.repeat(64)},
      }), {qos: 1});
    } else if (message.phase === 'execute') {
      mqttClient.publish(`${base}/ack`, JSON.stringify({
        version: 2, requestId: message.requestId, status: 'applied', httpStatus: 200,
        body: {ok: true, target: 'remote'},
      }), {qos: 1});
    }
  } else if (topic === `${base}/query`) {
    const page = new URL(message.path, 'http://device.invalid');
    const reply = page.pathname === '/api/events'
      ? JSON.stringify(page.searchParams.has('beforeId')
        ? {events: [{id: 1}], eventsHasMore: false}
        : {events: [{id: 2}], eventsHasMore: true, eventsNextBeforeId: 2})
      : responseBody;
    mqttClient.publish(`${base}/query-reply`, JSON.stringify({
      schemaVersion: 1, queryId: message.queryId, statusCode: 200,
      chunkIndex: 0, chunkCount: 1, data: reply,
    }), {qos: 1});
  } else if (topic === `${base}/time-request`) {
    mqttClient.publish(`${base}/time-reply`, JSON.stringify({
      schemaVersion: 1, nonce: message.nonce, status: 'available',
      utcMs: Date.now(), accuracyMs: 10,
    }), {qos: 1});
  }
};

try {
  await timeout(new Promise((resolve, reject) => {
    mqttClient.once('error', reject);
    mqttClient.once('connect', () => mqttClient.subscribe([
      `${base}/command`, `${base}/query`, `${base}/query-ack`, `${base}/time-reply`,
    ], {qos: 1}, (error) => error ? reject(error) : resolve()));
  }), 10000, 'TLS MQTT connection timed out');
  mqttClient.on('message', onMessage);
  const healthDeadline = Date.now() + 10000;
  let health;
  do {
    health = await request('GET', '/healthz');
    if (health.status === 200 && health.body.mqttConnected === true) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  } while (Date.now() < healthDeadline);
  assert.equal(health.status, 200);
  assert.equal(health.body.mqttConnected, true, 'Gateway must reconnect to the TLS broker before simulation');

  const deniedWindow = await request('POST', '/api/v1/setup/windows', {});
  assert.equal(deniedWindow.status, 403);
  const allowedWindow = await request('POST', '/api/v1/setup/windows', {}, {
    'x-mimivent-setup-secret': process.env.MQTT_PASSWORD,
  });
  assert.equal(allowedWindow.status, 200);
  assert.equal((await request('POST', '/api/v1/setup/windows', {})).status, 403);
  const newSession = await request('POST', '/api/v1/setup/sessions', {
    setupId: allowedWindow.body.setupId,
    setupSecret: allowedWindow.body.setupSecret,
    appInstanceId,
  });
  assert.equal(newSession.status, 200);
  const {setupId} = allowedWindow.body;
  const {sessionToken} = newSession.body;
  assert.ok(sessionToken);
  const setupPath = `/api/v1/setup/sessions/${setupId}`;
  const staged = await request('POST', `${setupPath}/service`, {
    sessionToken, deviceId, credentialId, token: serviceToken,
  });
  assert.equal(staged.status, 200, JSON.stringify(staged.body));
  const resumed = await request('POST', `${setupPath}/resume`, {sessionToken});
  assert.equal(resumed.status, 200);
  assert.equal(resumed.body.stage, 'pending_device');
  const premature = await request('POST', `${setupPath}/complete`, {sessionToken});
  assert.equal(premature.status, 409);
  await new Promise((resolve, reject) => mqttClient.publish(`${base}/state`, JSON.stringify({
    schemaVersion: 1, deviceId, bootId, seq: 1,
    sampledUptimeMs: 1,
    state: {fan: false, mode: 'auto', service: {
      candidateCredentialId: credentialId,
      candidateTransactionId: setupId,
      candidateState: 'activated',
    }},
  }), {qos: 1, retain: true}, (error) => error ? reject(error) : resolve()));
  let verified;
  const verifyDeadline = Date.now() + 10000;
  do {
    verified = await request('POST', `${setupPath}/verify`, {sessionToken});
    if (verified.status === 200) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  } while (Date.now() < verifyDeadline);
  assert.equal(verified.status, 200, JSON.stringify(verified.body));
  const completed = await request('POST', `${setupPath}/complete`, {sessionToken});
  assert.equal(completed.status, 200, JSON.stringify(completed.body));
  appToken = completed.body.appToken;
  assert.ok(appToken, 'Gateway app credential created');
  // 模拟 BLE confirm 后设备发布正式授权状态。
  await new Promise((resolve, reject) => mqttClient.publish(`${base}/state`, JSON.stringify({
    schemaVersion: 1, deviceId, bootId, seq: 2, sampledUptimeMs: 2,
    state: {fan: false, mode: 'auto', service: {credentialId}},
  }), {qos: 1, retain: false}, (error) => error ? reject(error) : resolve()));

  let state;
  const stateDeadline = Date.now() + 10000;
  do {
    state = await request('GET', `/api/v1/devices/${deviceId}/state`);
    if (state.status === 200 && state.body.state?.service?.credentialId === credentialId) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  } while (Date.now() < stateDeadline);
  assert.equal(state.status, 200, JSON.stringify(state.body));
  assert.equal(state.body.deviceId, deviceId);

  const control = await request('POST', `/api/v1/devices/${deviceId}/control`, {
    version: 1, requestId, path: '/api/timed', body: 'mode=on',
  });
  assert.equal(control.status, 200, JSON.stringify(control.body));
  assert.equal(control.body.httpStatus, 200);

  const query = await request('POST', `/api/v1/devices/${deviceId}/query`, {path: '/api/status'});
  assert.equal(query.status, 200, JSON.stringify(query.body));
  assert.equal(query.body.body.target, 'remote');

  const page1 = await request('POST', `/api/v1/devices/${deviceId}/query`, {
    path: '/api/events?start=1&end=100&limit=1',
  });
  assert.equal(page1.status, 200);
  assert.equal(page1.body.body.events[0].id, 2);
  assert.equal(page1.body.body.eventsHasMore, true);
  const page2 = await request('POST', `/api/v1/devices/${deviceId}/query`, {
    path: '/api/events?start=1&end=100&limit=1&beforeId=2',
  });
  assert.equal(page2.status, 200);
  assert.equal(page2.body.body.events[0].id, 1);
  assert.equal(page2.body.body.eventsHasMore, false);

  const publicSetup = await request('GET', '/setup');
  assert.equal(publicSetup.status, 404);
  assert.equal(publicSetup.body.error, 'SETUP_PAGE_DISABLED');
  console.info('REMOTE_DOCKER_SMOKE_OK tls=true setup=true resume=true state=true control=true query=true eventsPaging=true setupPageDisabled=true');
} finally {
  mqttClient.end(true);
}
