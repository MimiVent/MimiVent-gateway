import fs from 'node:fs';
import path from 'node:path';
import { certificateFingerprint } from '../app_setup.mjs';
import QRCode from 'qrcode';

const required = (key) => {
  const value = process.env[key]?.trim();
  if (!value) throw new Error(`Missing required environment variable: ${key}`);
  return value;
};
const setupType = process.env.APP_SETUP_TYPE?.trim() || 'nas';
if (!['nas', 'remote'].includes(setupType)) throw new Error('APP_SETUP_TYPE must be nas or remote');
const host = process.env.APP_SETUP_HOST?.trim() || required('NAS_IP');
const mqttHost = process.env.MQTT_EXTERNAL_HOST?.trim() || host;
const gatewayPort = Number(process.env.PORT || 8444);
const mqttPort = Number(process.env.MQTT_EXTERNAL_PORT || (setupType === 'remote' ? 8883 : 1883));
const uri = new URL(`mimivent://${setupType}`);
for (const [key, value] of Object.entries({
  host,
  gwPort: String(gatewayPort),
  pin: certificateFingerprint(required('TLS_CERT_FILE')),
  mqttPort: String(mqttPort),
  mqttUser: required('MQTT_USERNAME'),
  mqttPass: required('MQTT_PASSWORD'),
  ...(setupType === 'remote' ? {mqttHost, mqttTls: '1'} : {}),
})) uri.searchParams.set(key, value);

const output = path.resolve(process.env.SETUP_QR_OUTPUT || '/app/data/setup/mimivent-setup.png');
fs.mkdirSync(path.dirname(output), {recursive: true});
await QRCode.toFile(output, uri.toString(), {
  type: 'png', errorCorrectionLevel: 'Q', margin: 3, width: 720,
});
fs.chmodSync(output, 0o600);
console.info(`Setup QR image: ${output}`);
console.info(`Setup URI (contains MQTT credentials): ${uri.toString()}`);
