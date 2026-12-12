import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createAppSetupUri } from '../app_setup.mjs';

test('NAS 配置 URI 保持既有格式', () => {
  const uri = createAppSetupUri({
    host: '192.168.2.65', gatewayPort: 8444, certificatePin: 'a'.repeat(64),
    mqttPort: 1883, mqttUsername: 'mimivent', mqttPassword: 'strong-pass',
  });
  const parsed = new URL(uri);
  assert.equal(parsed.host, 'nas');
  assert.equal(parsed.searchParams.get('host'), '192.168.2.65');
  assert.equal(parsed.searchParams.has('mqttHost'), false);
});

test('Remote 配置 URI 分开指定 Gateway 与 TLS Broker 主机', () => {
  const uri = createAppSetupUri({
    host: 'gateway.example.test', mqttHost: 'mqtt.example.test', setupType: 'remote',
    mqttTls: true, gatewayPort: 8444, certificatePin: 'b'.repeat(64),
    mqttPort: 8883, mqttUsername: 'mimivent', mqttPassword: 'strong-pass',
  });
  const parsed = new URL(uri);
  assert.equal(parsed.protocol, 'mimivent:');
  assert.equal(parsed.host, 'remote');
  assert.equal(parsed.searchParams.get('host'), 'gateway.example.test');
  assert.equal(parsed.searchParams.get('mqttHost'), 'mqtt.example.test');
  assert.equal(parsed.searchParams.get('mqttTls'), '1');
});
