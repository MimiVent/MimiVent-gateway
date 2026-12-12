import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, rmdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { AuthorizationStore } from '../auth_store.mjs';
import { resolveControlDuringReset } from '../reset_control_guard.mjs';

const sha256 = (value) => createHash('sha256').update(value).digest('hex');

test('重置事务已提交时回执跨重启恢复，仅原手机凭据可读且过期失效', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-receipt-'));
  try {
    const dbPath = join(dir, 'gateway.sqlite');
    let db = new DatabaseSync(dbPath);
    let store = new AuthorizationStore(db, dir);
    const device = 'a'.repeat(32), app = 'b'.repeat(32), token = 'T'.repeat(43), requestId = randomUUID();
    const actor = {app_instance_id: app, token_hash: sha256(token), requestId};
    db.prepare('INSERT INTO app_credentials VALUES(?,?,?,?,?,?,NULL)').run(app, device, actor.token_hash, 'control', 'phone', 1);
    const begun = store.beginReset(device);
    store.commitResetDb(device, begun.resetId, 1000, actor);
    db.close();
    db = new DatabaseSync(dbPath);
    store = new AuthorizationStore(db, dir);
    store.recoverInterruptedResets(2000);
    const request = {headers: {authorization: `Bearer ${token}`, 'x-app-instance-id': app}};
    assert.equal(store.readResetReceipt(request, device, requestId, 2000), 'completed');
    assert.equal(store.readResetReceipt({headers: {...request.headers, authorization: `Bearer ${'X'.repeat(43)}`}}, device, requestId, 2000), null);
    assert.equal(store.readResetReceipt(request, device, requestId, 1000 + 24 * 60 * 60_000), null);
    db.close();
  } finally { rmSync(dir, {recursive: true, force: true}); }
});

test('旧单列主键迁移为 (device_id, app_instance_id) 后同手机可授权多台设备且小写归一化', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-mig-'));
  try {
    const dbPath = join(dir, 'gateway.sqlite');
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin', 'control')), name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL CHECK (role = 'control'), expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    `);
    const devAUpper = 'A'.repeat(32);
    const devB = 'b'.repeat(32);
    const phoneUpper = 'F'.repeat(32);
    const svcCredId = '1'.repeat(32);
    const svcToken = 's'.repeat(43);
    const setupId = randomUUID().toUpperCase();
    mkdirSync(join(dir, 'credentials'), { recursive: true });
    const credFile = `service-${devAUpper}-${setupId}.json`;
    writeFileSync(join(dir, 'credentials', credFile), JSON.stringify({
      schemaVersion: 1,
      deviceId: devAUpper,
      tokenId: svcCredId.toUpperCase(),
      token: svcToken,
    }));
    db.prepare('INSERT INTO service_credentials VALUES (?, ?, ?, ?, ?, ?)').run(
      devAUpper, svcCredId.toUpperCase(), sha256(svcToken), credFile, setupId, 1000,
    );
    const appTokA = 'a'.repeat(43);
    db.prepare('INSERT INTO app_credentials VALUES (?, ?, ?, ?, ?, ?, NULL)').run(
      phoneUpper, devAUpper, sha256(appTokA), 'control', 'Phone A', 1000,
    );

    const store = new AuthorizationStore(db, dir);
    // 同一部手机再兑换/签发第二台设备凭据，不得覆盖第一台设备的授权。
    const devBCredId = '2'.repeat(32);
    const devBToken = 't'.repeat(43);
    const winB = store.openSetupWindow();
    const sessB = store.createSetupSession({ setupId: winB.setupId, setupSecret: winB.setupSecret, appInstanceId: phoneUpper });
    assert.ok(store.saveServiceCredential({ setupId: sessB.setupId, sessionToken: sessB.sessionToken, deviceId: devB, tokenId: devBCredId, token: devBToken }));
    assert.ok(store.updateSetupStage({ setupId: sessB.setupId, sessionToken: sessB.sessionToken, stage: 'device_committed' }));
    assert.ok(store.updateSetupStage({ setupId: sessB.setupId, sessionToken: sessB.sessionToken, stage: 'verified' }));
    const issuedB = store.completeSetup({ setupId: sessB.setupId, sessionToken: sessB.sessionToken });
    assert.ok(issuedB);

    const authA = store.authenticateApp({
      headers: { authorization: `Bearer ${appTokA}`, 'x-app-instance-id': phoneUpper },
    }, devAUpper.toLowerCase());
    assert.ok(authA.entry, '设备 A 授权应保留并已小写归一化');
    assert.equal(authA.entry.device_id, 'a'.repeat(32));
    assert.equal(authA.entry.app_instance_id, 'f'.repeat(32));

    const authB = store.authenticateApp({
      headers: { authorization: `Bearer ${issuedB.appToken}`, 'x-app-instance-id': 'f'.repeat(32) },
    }, devB);
    assert.ok(authB.entry, '同一手机在设备 B 的授权应独立存在');
    assert.ok(store.readServiceCredential('a'.repeat(32)), '设备 A 凭据文件归一化后应可正常读取');
    const normalizedFile = join(dir, 'credentials', `service-${'a'.repeat(32)}-${setupId.toLowerCase()}.json`);
    assert.ok(existsSync(normalizedFile));
    assert.equal(JSON.parse(readFileSync(normalizedFile, 'utf8')).deviceId, 'a'.repeat(32));
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('存在大小写冲突的设备或手机凭据时必须报错回滚，不能静默覆盖', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-mig-conflict-'));
  try {
    const db = new DatabaseSync(join(dir, 'gateway.sqlite'));
    db.exec(`
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    `);
    const idLower = 'a'.repeat(32);
    const idUpper = 'A'.repeat(32);
    db.prepare('INSERT INTO app_credentials VALUES (?, ?, ?, ?, ?, ?, NULL)').run(
      idLower, '1'.repeat(32), sha256('x'.repeat(43)), 'control', 'Phone 1', 1000,
    );
    db.prepare('INSERT INTO app_credentials VALUES (?, ?, ?, ?, ?, ?, NULL)').run(
      idUpper, '2'.repeat(32), sha256('y'.repeat(43)), 'control', 'Phone 2', 2000,
    );
    assert.throws(() => new AuthorizationStore(db, dir), /MIGRATION_ID_CONFLICT/);
    // 验证数据库未被局部修改或删除
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM app_credentials').get().c, 2);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('setup_sessions 支持 verified -> failed 且重置日志区分 aborted 与 committed_db', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-reset-journal-'));
  try {
    const db = new DatabaseSync(join(dir, 'gateway.sqlite'));
    const store = new AuthorizationStore(db, dir);
    const deviceId = 'c'.repeat(32);
    const win = store.openSetupWindow();
    const sess = store.createSetupSession({ setupId: win.setupId, setupSecret: win.setupSecret, appInstanceId: 'd'.repeat(32) });
    assert.ok(store.saveServiceCredential({ setupId: sess.setupId, sessionToken: sess.sessionToken, deviceId, tokenId: 'e'.repeat(32), token: 'k'.repeat(43) }));
    assert.ok(store.updateSetupStage({ setupId: sess.setupId, sessionToken: sess.sessionToken, stage: 'device_committed' }));
    assert.ok(store.updateSetupStage({ setupId: sess.setupId, sessionToken: sess.sessionToken, stage: 'verified' }));
    assert.ok(store.completeSetup({ setupId: sess.setupId, sessionToken: sess.sessionToken }));

    // 另一条处于 verified 的会话允许迁入 failed
    const win2 = store.openSetupWindow();
    const sess2 = store.createSetupSession({ setupId: win2.setupId, setupSecret: win2.setupSecret, appInstanceId: '1'.repeat(32) });
    assert.ok(store.saveServiceCredential({ setupId: sess2.setupId, sessionToken: sess2.sessionToken, deviceId, tokenId: '2'.repeat(32), token: 'm'.repeat(43) }));
    assert.ok(store.updateSetupStage({ setupId: sess2.setupId, sessionToken: sess2.sessionToken, stage: 'device_committed' }));
    assert.ok(store.updateSetupStage({ setupId: sess2.setupId, sessionToken: sess2.sessionToken, stage: 'verified' }));
    const failed = store.updateSetupStage({ setupId: sess2.setupId, sessionToken: sess2.sessionToken, stage: 'failed' });
    assert.equal(failed?.stage, 'failed');
    assert.equal(store.resumeSetupSession({ setupId: sess2.setupId, sessionToken: sess2.sessionToken }), null);

    // 事务未提交即失败/中止：重开 Store 不应继续误删有效凭据
    const resetAbortId = randomUUID();
    assert.ok(store.beginReset(deviceId, resetAbortId));
    store.abortReset(resetAbortId);
    const storeAfterAbort = new AuthorizationStore(db, dir);
    storeAfterAbort.recoverInterruptedResets();
    assert.ok(storeAfterAbort.readServiceCredential(deviceId), '已中止的重置在重启后绝不能误删有效凭据');

    // started 状态崩溃：重启恢复应标记为 aborted 并保留授权
    const resetCrashBeforeCommit = randomUUID();
    assert.ok(storeAfterAbort.beginReset(deviceId, resetCrashBeforeCommit));
    const storeAfterCrash = new AuthorizationStore(db, dir);
    storeAfterCrash.recoverInterruptedResets();
    assert.ok(storeAfterCrash.readServiceCredential(deviceId), '未提交删除前崩溃，重启后保留既有授权');

    // committed_db 后崩溃：重启恢复应补删残留文件并标记 completed
    const resetCommitCrash = randomUUID();
    assert.ok(storeAfterCrash.beginReset(deviceId, resetCommitCrash));
    const committed = storeAfterCrash.commitResetDb(deviceId, resetCommitCrash);
    assert.ok(committed);
    assert.equal(storeAfterCrash.readServiceCredential(deviceId), null);
    const refPath = join(dir, 'credentials', committed.credentialRefs[0]);
    assert.ok(existsSync(refPath), '模拟删文件前崩溃，旧文件暂仍在磁盘');
    const storeAfterCommitCrash = new AuthorizationStore(db, dir);
    storeAfterCommitCrash.recoverInterruptedResets();
    assert.ok(!existsSync(refPath), 'committed_db 重启恢复必须清理残留凭据文件');
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('迁移期间进程在 DB 提交前后中断都不丢失服务凭据，重开可自愈恢复', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-mig-crash-'));
  try {
    const devUpper = 'A'.repeat(32);
    const devLower = 'a'.repeat(32);
    const tokUpper = '1'.repeat(32);
    const setupUuid = randomUUID().toUpperCase();
    const svcToken = 's'.repeat(43);
    const credDir = join(dir, 'credentials');
    mkdirSync(credDir, { recursive: true });
    const oldRef = `service-${devUpper}-${setupUuid}.json`;
    writeFileSync(join(credDir, oldRef), JSON.stringify({
      schemaVersion: 1,
      deviceId: devUpper,
      tokenId: tokUpper,
      token: svcToken,
    }));

    // 1) 模拟崩溃发生在“写入 .migbak 后、DB COMMIT 前”：原文件未移动，重开 Store 清理孤儿 .migbak 并正常完成迁移
    const orphanBak = `.mig-${'0'.repeat(16)}-service-${devLower}-${setupUuid.toLowerCase()}.json.migbak`;
    writeFileSync(join(credDir, orphanBak), '{"partial":true}');
    const db = new DatabaseSync(join(dir, 'gateway.sqlite'));
    db.exec(`
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    `);
    db.prepare('INSERT INTO service_credentials VALUES (?, ?, ?, ?, ?, ?)').run(
      devUpper, tokUpper, sha256(svcToken), oldRef, setupUuid, 1000,
    );
    const recoveredBeforeCommit = new AuthorizationStore(db, dir);
    assert.ok(recoveredBeforeCommit.readServiceCredential(devLower));
    assert.ok(!existsSync(join(credDir, orphanBak)));

    // 2) 模拟崩溃发生在“DB COMMIT 写入 pending_file_migrations 后、目标文件未落地前”
    const db2Path = join(dir, 'gateway2.sqlite');
    const dir2 = join(dir, 'dir2');
    const credDir2 = join(dir2, 'credentials');
    mkdirSync(credDir2, { recursive: true });
    const targetRef = `service-${devLower}-${setupUuid.toLowerCase()}.json`;
    const bakRef = `.mig-${'f'.repeat(16)}-${targetRef}.migbak`;
    writeFileSync(join(credDir2, bakRef), JSON.stringify({
      schemaVersion: 1,
      deviceId: devLower,
      tokenId: tokUpper,
      token: svcToken,
    }));
    const db2 = new DatabaseSync(db2Path);
    db2.exec(`
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT NOT NULL, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER, PRIMARY KEY (device_id, app_instance_id));
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE pending_file_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, old_ref TEXT NOT NULL, target_ref TEXT NOT NULL, bak_ref TEXT NOT NULL);
    `);
    db2.prepare('INSERT INTO service_credentials VALUES (?, ?, ?, ?, ?, ?)').run(
      devLower, tokUpper, sha256(svcToken), targetRef, setupUuid.toLowerCase(), 1000,
    );
    db2.prepare('INSERT INTO pending_file_migrations(old_ref, target_ref, bak_ref) VALUES (?, ?, ?)').run(
      oldRef, targetRef, bakRef,
    );
    const recoveredAfterCommit = new AuthorizationStore(db2, dir2);
    assert.ok(recoveredAfterCommit.readServiceCredential(devLower), 'DB 已提交后中断，启动重放日志必须恢复目标凭据');
    assert.ok(existsSync(join(credDir2, targetRef)));
    assert.ok(!existsSync(join(credDir2, bakRef)));
    db.close();
    db2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('DB COMMIT 后文件迁移抛异常时保留 .migbak 与待迁移日志，重开后可恢复凭据', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-mig-post-commit-'));
  try {
    const devUpper = 'B'.repeat(32);
    const devLower = 'b'.repeat(32);
    const tokUpper = '2'.repeat(32);
    const setupUuid = randomUUID().toUpperCase();
    const svcToken = 'u'.repeat(43);
    const credDir = join(dir, 'credentials');
    mkdirSync(credDir, { recursive: true });
    // 使用不同文件名作为旧引用，并在目标路径放同名目录以触发 COMMIT 后 renameSync 异常
    const oldRef = `legacy-${devUpper}-${setupUuid}.json`;
    const targetRef = `service-${devLower}-${setupUuid.toLowerCase()}.json`;
    writeFileSync(join(credDir, oldRef), JSON.stringify({
      schemaVersion: 1,
      deviceId: devUpper,
      tokenId: tokUpper,
      token: svcToken,
    }));
    mkdirSync(join(credDir, targetRef));

    const db = new DatabaseSync(join(dir, 'gateway.sqlite'));
    db.exec(`
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    `);
    db.prepare('INSERT INTO service_credentials VALUES (?, ?, ?, ?, ?, ?)').run(
      devUpper, tokUpper, sha256(svcToken), oldRef, setupUuid, 1000,
    );

    assert.throws(() => new AuthorizationStore(db, dir));
    const bakFiles = readdirSync(credDir).filter((name) => name.endsWith('.migbak'));
    assert.equal(bakFiles.length, 1, 'DB COMMIT 后文件迁移失败不得删除 .migbak 备份');
    const pendingRows = db.prepare('SELECT COUNT(*) AS c FROM pending_file_migrations').get();
    assert.equal(pendingRows.c, 1);

    // 清除阻塞后重启恢复，即使删除旧文件也能凭 .migbak 完成目标文件落地
    rmdirSync(join(credDir, targetRef));
    rmSync(join(credDir, oldRef));
    const recovered = new AuthorizationStore(db, dir);
    const cred = recovered.readServiceCredential(devLower);
    assert.ok(cred);
    assert.equal(cred.token, svcToken);
    assert.equal(readdirSync(credDir).filter((name) => name.endsWith('.migbak')).length, 0);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('旧凭据文件缺失时迁移必须报错中止，不能继续修改 DB 引用', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-mig-missing-file-'));
  try {
    const devUpper = 'C'.repeat(32);
    const tokUpper = '3'.repeat(32);
    const setupUuid = randomUUID().toUpperCase();
    const db = new DatabaseSync(join(dir, 'gateway.sqlite'));
    db.exec(`
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    `);
    const missingRef = `service-${devUpper}-${setupUuid}.json`;
    db.prepare('INSERT INTO service_credentials VALUES (?, ?, ?, ?, ?, ?)').run(
      devUpper, tokUpper, sha256('v'.repeat(43)), missingRef, setupUuid, 1000,
    );

    assert.throws(() => new AuthorizationStore(db, dir), /MIGRATION_ID_CONFLICT: missing credential file/);
    const row = db.prepare('SELECT device_id, credential_ref FROM service_credentials').get();
    assert.equal(row.device_id, devUpper);
    assert.equal(row.credential_ref, missingRef);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('重置期间并发控制请求先查原请求阶段，已进入 execute 的同编号重试绝不返回 commandPublished: false', () => {
  const key = 'dev:tok:req1';
  const digest = 'digest-a';

  // 1) 原请求仍在 pending 且处于 execute 阶段
  const pendingExec = new Map([[key, { digest, phase: 'execute_delivery_uncertain' }]]);
  assert.deepEqual(
    resolveControlDuringReset({ key, digest, completed: new Map(), pending: pendingExec, interruptedUncertain: new Map() }),
    { status: 504, body: { error: 'DEVICE_AUTH_RESET_RESULT_UNKNOWN', commandPublished: true } },
  );
  assert.deepEqual(
    resolveControlDuringReset({ key, digest: 'digest-b', completed: new Map(), pending: pendingExec, interruptedUncertain: new Map() }),
    { status: 409, body: { error: 'REQUEST_ID_CONFLICT', commandPublished: true } },
  );

  // 2) Phase 1 已清理 pending 并记录在 interruptedUncertain，此时延迟到的同编号重试仍返回结果未知
  const interrupted = new Map([[key, { deviceId: 'dev', digest }]]);
  assert.deepEqual(
    resolveControlDuringReset({ key, digest, completed: new Map(), pending: new Map(), interruptedUncertain: interrupted }),
    { status: 504, body: { error: 'DEVICE_AUTH_RESET_RESULT_UNKNOWN', commandPublished: true } },
  );
  assert.deepEqual(
    resolveControlDuringReset({ key, digest: 'digest-b', completed: new Map(), pending: new Map(), interruptedUncertain: interrupted }),
    { status: 409, body: { error: 'REQUEST_ID_CONFLICT', commandPublished: true } },
  );

  // 3) completed 已存在同 ID 不同正文 -> 409 REQUEST_ID_CONFLICT + commandPublished: true
  const completed = new Map([[key, { digest, response: { httpStatus: 200 } }]]);
  assert.deepEqual(
    resolveControlDuringReset({ key, digest: 'digest-b', completed, pending: new Map(), interruptedUncertain: new Map() }),
    { status: 409, body: { error: 'REQUEST_ID_CONFLICT', commandPublished: true } },
  );

  // 4) 全新未发送过的 requestId 才允许返回 commandPublished: false
  assert.deepEqual(
    resolveControlDuringReset({ key: 'dev:tok:brand-new', digest, completed, pending: new Map(), interruptedUncertain: new Map() }),
    { status: 409, body: { error: 'DEVICE_RESET_IN_PROGRESS', commandPublished: false } },
  );
});

test('重放 pending_file_migrations 时若 .migbak 缺失且目标不可验证则保日志拒启动，目标已匹配则正常清理', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mv-mig-missing-bak-'));
  try {
    const devLower = 'd'.repeat(32);
    const tokLower = '4'.repeat(32);
    const setupUuid = randomUUID().toLowerCase();
    const svcToken = 'w'.repeat(43);
    const credDir = join(dir, 'credentials');
    mkdirSync(credDir, { recursive: true });
    const oldRef = `legacy-${devLower}-${setupUuid}.json`;
    const targetRef = `service-${devLower}-${setupUuid}.json`;
    const bakRef = `.mig-${'a'.repeat(16)}-${targetRef}.migbak`;
    writeFileSync(join(credDir, oldRef), JSON.stringify({
      schemaVersion: 1, deviceId: devLower, tokenId: tokLower, token: svcToken,
    }));

    const db = new DatabaseSync(join(dir, 'gateway.sqlite'));
    db.exec(`
      CREATE TABLE setup_windows (setup_id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER);
      CREATE TABLE setup_sessions (setup_id TEXT PRIMARY KEY, session_hash TEXT NOT NULL, app_instance_id TEXT NOT NULL, device_id TEXT, stage TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE service_credentials (device_id TEXT PRIMARY KEY, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, setup_id TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE staged_service_credentials (setup_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, token_id TEXT NOT NULL, token_hash TEXT NOT NULL, credential_ref TEXT NOT NULL, updated_at INTEGER NOT NULL);
      CREATE TABLE app_credentials (app_instance_id TEXT NOT NULL, device_id TEXT NOT NULL, token_hash TEXT NOT NULL, role TEXT NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER, PRIMARY KEY (device_id, app_instance_id));
      CREATE TABLE app_invites (invite_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_by TEXT NOT NULL, used_at INTEGER);
      CREATE TABLE gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE pending_file_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, old_ref TEXT NOT NULL, target_ref TEXT NOT NULL, bak_ref TEXT NOT NULL);
    `);
    db.prepare('INSERT INTO service_credentials VALUES (?, ?, ?, ?, ?, ?)').run(
      devLower, tokLower, sha256(svcToken), targetRef, setupUuid, 1000,
    );
    db.prepare('INSERT INTO pending_file_migrations(old_ref, target_ref, bak_ref) VALUES (?, ?, ?)').run(
      oldRef, targetRef, bakRef,
    );

    // 1) .migbak 缺失且 target 文件不存在：必须报错停止，不得删日志或删 oldRef
    assert.throws(() => new AuthorizationStore(db, dir), /MIGRATION_ID_CONFLICT: missing migration backup/);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM pending_file_migrations').get().c, 1);
    assert.ok(existsSync(join(credDir, oldRef)));

    // 2) target 文件存在但凭据不匹配：仍拒绝清理
    writeFileSync(join(credDir, targetRef), JSON.stringify({
      schemaVersion: 1, deviceId: devLower, tokenId: tokLower, token: 'z'.repeat(43),
    }));
    assert.throws(() => new AuthorizationStore(db, dir), /MIGRATION_ID_CONFLICT: migration target mismatch/);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM pending_file_migrations').get().c, 1);
    assert.ok(existsSync(join(credDir, oldRef)));

    // 3) target 文件已存在且完全匹配数据库凭据（模拟崩溃发生在删除日志前一步）：允许放行并完成清理
    writeFileSync(join(credDir, targetRef), JSON.stringify({
      schemaVersion: 1, deviceId: devLower, tokenId: tokLower, token: svcToken,
    }));
    const store = new AuthorizationStore(db, dir);
    assert.equal(store.readServiceCredential(devLower)?.token, svcToken);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM pending_file_migrations').get().c, 0);
    assert.ok(!existsSync(join(credDir, oldRef)));
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
