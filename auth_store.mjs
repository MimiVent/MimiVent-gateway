import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const opaqueToken = () => crypto.randomBytes(32).toString('base64url');
const hash = (value) => crypto.createHash('sha256').update(value).digest('hex');
const HEX32_RE = /^[0-9a-f]{32}$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const FLEX_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const normalizeHex32 = (value) => (typeof value === 'string' && HEX32_RE.test(value) ? value.toLowerCase() : null);
const normalizeUuid = (value) => (typeof value === 'string' && FLEX_UUID_RE.test(value) ? value.toLowerCase() : null);
const normalizeStrictUuid = (value) => (typeof value === 'string' && UUID_RE.test(value) ? value.toLowerCase() : null);
const isValidCredRef = (name) => typeof name === 'string' && /^[a-zA-Z0-9._-]+\.json$/.test(name);
const isValidMigBakRef = (name) => typeof name === 'string' && /^\.mig-[0-9a-f]{16}-[a-zA-Z0-9._-]+\.migbak$/.test(name);

/** 持久化 Gateway 首配、设备服务凭据及手机授权。 */
export class AuthorizationStore {
  constructor(database, dataDir) {
    this.database = database;
    this.credentialDir = path.join(dataDir, 'credentials');
    fs.mkdirSync(this.credentialDir, {recursive: true, mode: 0o700});
    try { fs.chmodSync(this.credentialDir, 0o700); } catch { /* 由 NAS 文件系统权限兜底 */ }
    this.database.exec(`
      CREATE TABLE IF NOT EXISTS setup_windows (
        setup_id TEXT PRIMARY KEY,
        secret_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS setup_sessions (
        setup_id TEXT PRIMARY KEY,
        session_hash TEXT NOT NULL,
        app_instance_id TEXT NOT NULL,
        device_id TEXT,
        stage TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS service_credentials (
        device_id TEXT PRIMARY KEY,
        token_id TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        credential_ref TEXT NOT NULL,
        setup_id TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS staged_service_credentials (
        setup_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        token_id TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        credential_ref TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS app_credentials (
        app_instance_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'control')),
        name TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER,
        PRIMARY KEY (device_id, app_instance_id)
      );
      CREATE TABLE IF NOT EXISTS app_invites (
        invite_hash TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role = 'control'),
        expires_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        used_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS gateway_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS device_resets (
        reset_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        stage TEXT NOT NULL CHECK (stage IN ('started', 'committed_db', 'aborted', 'completed')),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS reset_receipts (
        reset_id TEXT PRIMARY KEY,
        journal_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        app_instance_id TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS pending_file_migrations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        old_ref TEXT NOT NULL,
        target_ref TEXT NOT NULL,
        bak_ref TEXT NOT NULL
      );
    `);
    this.#applyPendingFileMigrations();
    this.#migrateSchemaAndNormalizeIds();
    this.database.exec(`
      CREATE INDEX IF NOT EXISTS idx_app_credentials_device_created
        ON app_credentials(device_id, created_at);
      CREATE INDEX IF NOT EXISTS idx_app_credentials_app
        ON app_credentials(app_instance_id);
      CREATE INDEX IF NOT EXISTS idx_app_invites_device
        ON app_invites(device_id);
      CREATE INDEX IF NOT EXISTS idx_setup_sessions_device
        ON setup_sessions(device_id);
      CREATE INDEX IF NOT EXISTS idx_device_resets_device_stage
        ON device_resets(device_id, stage);
    `);
    // 角色列仅用于兼容既有 SQLite 文件；升级后所有既有手机统一为普通授权手机。
    this.database.prepare(`
      UPDATE app_credentials
      SET role='control',
          name=CASE WHEN name='NAS 初始管理员' THEN 'NAS 初始手机' ELSE name END
      WHERE role='admin' OR name='NAS 初始管理员'
    `).run();
    const sessionColumns = new Set(this.database.prepare('PRAGMA table_info(setup_sessions)').all().map((row) => row.name));
    if (!sessionColumns.has('expires_at')) {
      this.database.exec('ALTER TABLE setup_sessions ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0');
      this.database.exec(`UPDATE setup_sessions SET expires_at=updated_at+86400000 WHERE expires_at=0`);
    }
    this.windowPut = this.database.prepare(`
      INSERT INTO setup_windows(setup_id, secret_hash, expires_at, consumed_at)
      VALUES(?, ?, ?, NULL)
      ON CONFLICT(setup_id) DO UPDATE SET secret_hash=excluded.secret_hash,
        expires_at=excluded.expires_at, consumed_at=NULL`);
    this.windowGet = this.database.prepare(
      'SELECT secret_hash, expires_at, consumed_at FROM setup_windows WHERE setup_id=?');
    this.windowConsume = this.database.prepare(
      'UPDATE setup_windows SET consumed_at=? WHERE setup_id=? AND consumed_at IS NULL');
    this.sessionPut = this.database.prepare(`
      INSERT INTO setup_sessions(setup_id, session_hash, app_instance_id, device_id, stage, created_at, updated_at, expires_at)
      VALUES(?, ?, ?, NULL, 'session_active', ?, ?, ?)
      ON CONFLICT(setup_id) DO NOTHING`);
    this.sessionGet = this.database.prepare(
      'SELECT * FROM setup_sessions WHERE setup_id=? AND session_hash=?');
    this.sessionUpdate = this.database.prepare(
      'UPDATE setup_sessions SET device_id=?, stage=?, updated_at=? WHERE setup_id=? AND session_hash=?');
    this.sessionRenew = this.database.prepare(
      'UPDATE setup_sessions SET updated_at=?, expires_at=? WHERE setup_id=? AND session_hash=?');
    this.servicePut = this.database.prepare(`
      INSERT INTO service_credentials(device_id, token_id, token_hash, credential_ref, setup_id, updated_at)
      VALUES(?, ?, ?, ?, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET token_id=excluded.token_id,
        token_hash=excluded.token_hash, credential_ref=excluded.credential_ref,
        setup_id=excluded.setup_id, updated_at=excluded.updated_at`);
    this.serviceGet = this.database.prepare(
      'SELECT * FROM service_credentials WHERE device_id=?');
    this.stagedServicePut = this.database.prepare(`
      INSERT INTO staged_service_credentials(setup_id, device_id, token_id, token_hash, credential_ref, updated_at)
      VALUES(?, ?, ?, ?, ?, ?)
      ON CONFLICT(setup_id) DO UPDATE SET device_id=excluded.device_id, token_id=excluded.token_id,
        token_hash=excluded.token_hash, credential_ref=excluded.credential_ref, updated_at=excluded.updated_at`);
    this.stagedServiceGet = this.database.prepare(
      'SELECT * FROM staged_service_credentials WHERE setup_id=? AND device_id=?');
    this.stagedServiceDelete = this.database.prepare(
      'DELETE FROM staged_service_credentials WHERE setup_id=?');
    this.appPut = this.database.prepare(`
      INSERT INTO app_credentials(app_instance_id, device_id, token_hash, role, name, created_at, revoked_at)
      VALUES(?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT(device_id, app_instance_id) DO UPDATE SET
        token_hash=excluded.token_hash, role=excluded.role, name=excluded.name,
        created_at=excluded.created_at, revoked_at=NULL`);
    this.appGet = this.database.prepare(
      'SELECT * FROM app_credentials WHERE app_instance_id=? AND device_id=?');
    this.appList = this.database.prepare(`
      SELECT app_instance_id, role, name, created_at, revoked_at
      FROM app_credentials WHERE device_id=? ORDER BY created_at`);
    this.appRevoke = this.database.prepare(
      'UPDATE app_credentials SET revoked_at=? WHERE app_instance_id=? AND device_id=? AND revoked_at IS NULL');
    this.invitePut = this.database.prepare(`
      INSERT INTO app_invites(invite_hash, device_id, role, expires_at, created_by, used_at)
      VALUES(?, ?, 'control', ?, ?, NULL)`);
    this.inviteGet = this.database.prepare(
      'SELECT * FROM app_invites WHERE invite_hash=?');
    this.inviteConsume = this.database.prepare(
      'UPDATE app_invites SET used_at=? WHERE invite_hash=? AND used_at IS NULL');
    this.metaGet = this.database.prepare('SELECT value FROM gateway_meta WHERE key=?');
    this.metaPut = this.database.prepare('INSERT OR IGNORE INTO gateway_meta(key, value) VALUES(?, ?)');
    this.metaPut.run('client_id', crypto.randomUUID());
    this.pruneExpiredSetupData();
    this.pruneCredentialFiles();
  }

  pruneExpiredSetupData(now = Date.now()) {
    this.database.prepare('DELETE FROM setup_windows WHERE expires_at<=?').run(now);
    this.database.prepare(`DELETE FROM staged_service_credentials WHERE setup_id IN (
      SELECT setup_id FROM setup_sessions WHERE expires_at<=? AND stage IN ('cancelled', 'failed')
    )`).run(now);
  }

  gatewayClientId() { return this.metaGet.get('client_id').value; }

  openSetupWindow(now = Date.now(), ttlMs = 5 * 60_000) {
    this.database.prepare('DELETE FROM setup_windows WHERE consumed_at IS NOT NULL OR expires_at<=?').run(now);
    this.database.prepare('UPDATE setup_windows SET consumed_at=? WHERE consumed_at IS NULL').run(now);
    const setupId = crypto.randomUUID();
    const secret = opaqueToken();
    this.windowPut.run(setupId, hash(secret), now + ttlMs);
    return {setupId, setupSecret: secret, expiresAt: now + ttlMs};
  }

  createSetupSession({setupId, setupSecret, appInstanceId, now = Date.now(), ttlMs = 24 * 60 * 60_000}) {
    const normSetupId = normalizeUuid(setupId);
    const normAppId = normalizeHex32(appInstanceId);
    if (!normSetupId || !normAppId || !/^[A-Za-z0-9_-]{43}$/.test(setupSecret ?? '')) return null;
    const window = this.windowGet.get(normSetupId);
    if (!window || window.consumed_at !== null || window.expires_at <= now ||
        !crypto.timingSafeEqual(Buffer.from(window.secret_hash, 'hex'), Buffer.from(hash(setupSecret), 'hex'))) return null;
    const sessionToken = opaqueToken();
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const consumed = this.windowConsume.run(now, normSetupId);
      if (Number(consumed.changes) !== 1) { this.database.exec('ROLLBACK'); return null; }
      this.sessionPut.run(normSetupId, hash(sessionToken), normAppId, now, now, now + ttlMs);
      const session = this.database.prepare('SELECT setup_id FROM setup_sessions WHERE setup_id=?').get(normSetupId);
      if (!session) throw new Error('SETUP_SESSION_CREATE_FAILED');
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return {setupId: normSetupId, sessionToken};
  }

  getSetupSession(setupId, sessionToken, now = Date.now()) {
    const normSetupId = normalizeUuid(setupId);
    if (!normSetupId || !/^[A-Za-z0-9_-]{43}$/.test(sessionToken ?? '')) return null;
    const session = this.sessionGet.get(normSetupId, hash(sessionToken)) ?? null;
    return session && session.expires_at > now ? session : null;
  }

  /** 用本机加密存储的会话令牌恢复中断事务；候选授权在设备上已激活时不能因 TTL 到期丢失恢复通道。 */
  resumeSetupSession({setupId, sessionToken, now = Date.now(), ttlMs = 24 * 60 * 60_000}) {
    const normSetupId = normalizeUuid(setupId);
    if (!normSetupId || !/^[A-Za-z0-9_-]{43}$/.test(sessionToken ?? '')) return null;
    const session = this.sessionGet.get(normSetupId, hash(sessionToken)) ?? null;
    if (!session || ['cancelled', 'failed'].includes(session.stage)) return null;
    this.sessionRenew.run(now, now + ttlMs, normSetupId, hash(sessionToken));
    return {...session, updated_at: now, expires_at: now + ttlMs};
  }

  saveServiceCredential({setupId, sessionToken, deviceId, tokenId, token, now = Date.now()}) {
    const normSetupId = normalizeUuid(setupId);
    const normDeviceId = normalizeHex32(deviceId);
    const normTokenId = normalizeHex32(tokenId);
    const session = this.getSetupSession(normSetupId, sessionToken, now);
    if (!session || !['session_active', 'pending_device', 'device_committed', 'verified'].includes(session.stage) ||
        !normDeviceId || !normTokenId ||
        (session.device_id && session.device_id !== normDeviceId) ||
        !/^[A-Za-z0-9_-]{43}$/.test(token ?? '')) return false;
    // 允许 BLE 端重新建立服务授权时覆盖 Gateway 残留的旧授权。
    // 这一步只暂存候选；只有设备上报新 credentialId 并通过 verify 后才会替换现有数据。
    const reference = `service-${normDeviceId}-${normSetupId}.json`;
    const target = path.join(this.credentialDir, reference);
    const temp = `${target}.${crypto.randomBytes(8).toString('hex')}.tmp`;
    const content = JSON.stringify({schemaVersion: 1, deviceId: normDeviceId, tokenId: normTokenId, token});
    const fd = fs.openSync(temp, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, content, 'utf8');
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    try {
      fs.renameSync(temp, target);
      const dirFd = fs.openSync(this.credentialDir, 'r');
      try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
      this.database.exec('BEGIN IMMEDIATE');
      try {
        this.stagedServicePut.run(normSetupId, normDeviceId, normTokenId, hash(token), reference, now);
        const stage = session.stage === 'session_active' ? 'pending_device' : session.stage;
        this.sessionUpdate.run(normDeviceId, stage, now, normSetupId, hash(sessionToken));
        this.database.exec('COMMIT');
      } catch (error) { this.database.exec('ROLLBACK'); throw error; }
    } catch (error) {
      try { fs.unlinkSync(temp); } catch { /* 已 rename 或已清理 */ }
      throw error;
    }
    return true;
  }

  updateSetupStage({setupId, sessionToken, stage, now = Date.now()}) {
    const normSetupId = normalizeUuid(setupId);
    const session = this.getSetupSession(normSetupId, sessionToken, now);
    if (!session) return null;
    if (!['device_committed', 'verified', 'completed', 'failed'].includes(stage)) return null;
    const allowed = {
      device_committed: ['pending_device', 'device_committed'],
      verified: ['device_committed', 'verified'],
      completed: [],
      failed: ['session_active', 'pending_device', 'device_committed', 'verified', 'failed'],
    };
    if (!allowed[stage].includes(session.stage)) return null;
    this.sessionUpdate.run(session.device_id, stage, now, normSetupId, hash(sessionToken));
    return this.getSetupSession(normSetupId, sessionToken, now);
  }

  /** 只取消尚未提交到设备的配置；提交后只能恢复验证或经 BLE 撤销。 */
  cancelSetup({setupId, sessionToken, devicePendingCancelled = false, now = Date.now()}) {
    const normSetupId = normalizeUuid(setupId);
    const session = this.getSetupSession(normSetupId, sessionToken, now);
    if (!session || !['session_active', 'pending_device'].includes(session.stage)) return null;
    if (session.stage === 'pending_device' && devicePendingCancelled !== true) return null;

    const staged = session.device_id
      ? this.stagedServiceGet.get(normSetupId, session.device_id)
      : null;
    this.database.exec('BEGIN IMMEDIATE');
    try {
      this.stagedServiceDelete.run(normSetupId);
      this.sessionUpdate.run(session.device_id, 'cancelled', now, normSetupId, hash(sessionToken));
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    if (staged?.credential_ref) {
      try { fs.unlinkSync(path.join(this.credentialDir, staged.credential_ref)); } catch { /* DB 已取消，启动时清理孤儿 */ }
    }
    return this.getSetupSession(normSetupId, sessionToken, now);
  }

  completeSetup({setupId, sessionToken, now = Date.now()}) {
    const normSetupId = normalizeUuid(setupId);
    const session = this.getSetupSession(normSetupId, sessionToken, now);
    if (!session || !session.device_id) return null;
    if (session.stage === 'completed') {
      if (!this.readServiceCredential(session.device_id)) return null;
      const existing = this.appGet.get(session.app_instance_id, session.device_id);
      if (!existing || existing.revoked_at !== null) return null;
      return this.issueAppCredential({
        appInstanceId: session.app_instance_id,
        deviceId: session.device_id,
        role: 'control',
        name: existing.name,
        now,
      });
    }
    if (session.stage !== 'verified') return null;
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const staged = this.stagedServiceGet.get(normSetupId, session.device_id);
      if (!staged) { this.database.exec('ROLLBACK'); return null; }
      const previous = this.serviceGet.get(session.device_id);
      this.servicePut.run(staged.device_id, staged.token_id, staged.token_hash,
        staged.credential_ref, normSetupId, now);
      this.stagedServiceDelete.run(normSetupId);
      // 新服务已通过设备侧核验，视为一次明确的重新配置：旧手机权限与未用邀请失效，
      // 当前通过 BLE 完成配置的手机成为首个普通授权手机。整个切换与签发在同一事务内提交。
      this.database.prepare('DELETE FROM app_credentials WHERE device_id=?').run(session.device_id);
      this.database.prepare('DELETE FROM app_invites WHERE device_id=?').run(session.device_id);
      const credential = this.issueAppCredential({
        appInstanceId: session.app_instance_id,
        deviceId: session.device_id,
        role: 'control',
        name: 'NAS 初始手机',
        now,
      });
      if (!credential) throw new Error('APP_CREDENTIAL_ISSUE_FAILED');
      this.sessionUpdate.run(session.device_id, 'completed', now, normSetupId, hash(sessionToken));
      this.database.exec('COMMIT');
      if (previous?.credential_ref && previous.credential_ref !== staged.credential_ref) {
        try { fs.unlinkSync(path.join(this.credentialDir, previous.credential_ref)); } catch { /* 启动时清理孤儿 */ }
      }
      return credential;
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  listApps(deviceId) {
    const normDeviceId = normalizeHex32(deviceId);
    return normDeviceId ? this.appList.all(normDeviceId) : [];
  }

  revokeApp({deviceId, appInstanceId, now = Date.now()}) {
    const normDeviceId = normalizeHex32(deviceId);
    const normAppId = normalizeHex32(appInstanceId);
    if (!normDeviceId || !normAppId) return false;
    const entry = this.appGet.get(normAppId, normDeviceId);
    if (!entry || entry.revoked_at !== null) return false;
    return Number(this.appRevoke.run(now, normAppId, normDeviceId).changes) === 1;
  }

  /**
   * 重置阶段 1：写入持久化意图日志 `started`，阻塞并发重置。
   */
  beginReset(deviceId, resetId = crypto.randomUUID(), now = Date.now()) {
    const normDeviceId = normalizeHex32(deviceId);
    const normResetId = normalizeUuid(resetId);
    if (!normDeviceId || !normResetId) return null;
    const existing = this.database.prepare(
      "SELECT reset_id FROM device_resets WHERE device_id=? AND stage IN ('started', 'committed_db') LIMIT 1"
    ).get(normDeviceId);
    if (existing) return null;
    this.database.prepare(
      "INSERT INTO device_resets(reset_id, device_id, stage, created_at, updated_at) VALUES(?, ?, 'started', ?, ?)"
    ).run(normResetId, normDeviceId, now, now);
    return {resetId: normResetId, deviceId: normDeviceId};
  }

  /**
   * 重置阶段 2：在单个 SQLite 事务内清除所有设备关联授权并标记会话失效。
   */
  commitResetDb(deviceId, resetId, now = Date.now(), receiptActor = null) {
    const normDeviceId = normalizeHex32(deviceId);
    const normResetId = normalizeUuid(resetId);
    if (!normDeviceId || !normResetId) return null;
    const rows = [
      ...this.database.prepare('SELECT credential_ref FROM service_credentials WHERE device_id=?').all(normDeviceId),
      ...this.database.prepare('SELECT credential_ref FROM staged_service_credentials WHERE device_id=?').all(normDeviceId),
    ];
    this.database.exec('BEGIN IMMEDIATE');
    try {
      if (receiptActor) {
        this.database.prepare('DELETE FROM reset_receipts WHERE expires_at<=?').run(now);
        this.database.prepare('INSERT INTO reset_receipts(reset_id, journal_id, device_id, app_instance_id, token_hash, expires_at) VALUES(?,?,?,?,?,?)')
          .run(receiptActor.requestId, normResetId, normDeviceId, receiptActor.app_instance_id, receiptActor.token_hash, now + 24 * 60 * 60_000);
      }
      this.database.prepare('DELETE FROM app_credentials WHERE device_id=?').run(normDeviceId);
      this.database.prepare('DELETE FROM app_invites WHERE device_id=?').run(normDeviceId);
      this.database.prepare('DELETE FROM service_credentials WHERE device_id=?').run(normDeviceId);
      this.database.prepare('DELETE FROM staged_service_credentials WHERE device_id=?').run(normDeviceId);
      this.database.prepare(`
        UPDATE setup_sessions
        SET stage='failed', updated_at=?
        WHERE device_id=? AND stage NOT IN ('completed', 'cancelled', 'failed')
      `).run(now, normDeviceId);
      if (this.#tableExists('read_grants')) {
        this.database.prepare('DELETE FROM read_grants WHERE device_id=?').run(normDeviceId);
      }
      if (this.#tableExists('state_snapshots')) {
        this.database.prepare('DELETE FROM state_snapshots WHERE device_id=?').run(normDeviceId);
      }
      this.database.prepare(
        "UPDATE device_resets SET stage='committed_db', updated_at=? WHERE reset_id=? AND device_id=? AND stage='started'"
      ).run(now, normResetId, normDeviceId);
      this.database.exec('COMMIT');
    } catch (error) {
      this.database.exec('ROLLBACK');
      throw error;
    }
    return {credentialRefs: rows.map((row) => row.credential_ref).filter(Boolean)};
  }

  readResetReceipt(request, deviceId, resetId, now = Date.now()) {
    const id = normalizeUuid(resetId), device = normalizeHex32(deviceId);
    const app = normalizeHex32(request.headers['x-app-instance-id']);
    const token = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(request.headers.authorization ?? '');
    if (!id || !device || !app || !token) return null;
    const row = this.database.prepare(`SELECT r.token_hash, d.stage FROM reset_receipts r
      JOIN device_resets d ON d.reset_id=r.journal_id
      WHERE r.reset_id=? AND r.device_id=? AND r.app_instance_id=? AND r.expires_at>?`).get(id, device, app, now);
    if (!row || !crypto.timingSafeEqual(Buffer.from(row.token_hash, 'hex'), Buffer.from(hash(token[1]), 'hex'))) return null;
    return row.stage;
  }

  hasResetReceipt(resetId, now = Date.now()) {
    const id = normalizeUuid(resetId);
    return !!id && !!this.database.prepare('SELECT 1 FROM reset_receipts WHERE reset_id=? AND expires_at>?').get(id, now);
  }

  abortReset(resetId, now = Date.now()) {
    const normResetId = normalizeUuid(resetId);
    if (!normResetId) return;
    this.database.prepare(
      "UPDATE device_resets SET stage='aborted', updated_at=? WHERE reset_id=? AND stage='started'"
    ).run(now, normResetId);
  }

  finishReset(resetId, credentialRefs = [], now = Date.now()) {
    const normResetId = normalizeUuid(resetId);
    for (const ref of credentialRefs) {
      if (!isValidCredRef(ref)) continue;
      try { fs.unlinkSync(path.join(this.credentialDir, ref)); } catch { /* 启动时清理孤儿 */ }
    }
    if (normResetId) {
      this.database.prepare(
        "UPDATE device_resets SET stage='completed', updated_at=? WHERE reset_id=? AND stage='committed_db'"
      ).run(now, normResetId);
    }
  }

  /** 启动恢复未完成重置：未提交则安全中止保留授权；已提交 DB 删除则幂等清理残留磁盘与会话状态。 */
  recoverInterruptedResets(now = Date.now()) {
    const rows = this.database.prepare(
      "SELECT reset_id, device_id, stage FROM device_resets WHERE stage IN ('started', 'committed_db') ORDER BY created_at"
    ).all();
    const cleanedDevices = [];
    for (const row of rows) {
      if (row.stage === 'started') {
        this.abortReset(row.reset_id, now);
        continue;
      }
      if (row.stage === 'committed_db') {
        this.database.exec('BEGIN IMMEDIATE');
        try {
          this.database.prepare('DELETE FROM app_credentials WHERE device_id=?').run(row.device_id);
          this.database.prepare('DELETE FROM app_invites WHERE device_id=?').run(row.device_id);
          this.database.prepare('DELETE FROM service_credentials WHERE device_id=?').run(row.device_id);
          this.database.prepare('DELETE FROM staged_service_credentials WHERE device_id=?').run(row.device_id);
          this.database.prepare(`
            UPDATE setup_sessions SET stage='failed', updated_at=?
            WHERE device_id=? AND stage NOT IN ('completed', 'cancelled', 'failed')
          `).run(now, row.device_id);
          if (this.#tableExists('read_grants')) {
            this.database.prepare('DELETE FROM read_grants WHERE device_id=?').run(row.device_id);
          }
          if (this.#tableExists('state_snapshots')) {
            this.database.prepare('DELETE FROM state_snapshots WHERE device_id=?').run(row.device_id);
          }
          this.database.prepare(
            "UPDATE device_resets SET stage='completed', updated_at=? WHERE reset_id=?"
          ).run(now, row.reset_id);
          this.database.exec('COMMIT');
        } catch (error) {
          this.database.exec('ROLLBACK');
          throw error;
        }
        cleanedDevices.push(row.device_id);
      }
    }
    this.pruneCredentialFiles();
    return cleanedDevices;
  }

  /**
   * 清除一台设备的全部授权（服务凭据 + 所有手机凭据 + 候选）。
   * 用于设备侧已清除服务授权后的同步复位，清除所有手机凭据与候选授权。
   */
  resetDevice(deviceId) {
    const begun = this.beginReset(deviceId);
    if (!begun) return false;
    try {
      const committed = this.commitResetDb(begun.deviceId, begun.resetId);
      this.finishReset(begun.resetId, committed?.credentialRefs ?? []);
      return true;
    } catch (error) {
      this.abortReset(begun.resetId);
      throw error;
    }
  }

  readServiceCredential(deviceId) {
    const normDeviceId = normalizeHex32(deviceId);
    const row = normDeviceId ? this.serviceGet.get(normDeviceId) : null;
    if (!row || !isValidCredRef(row.credential_ref)) return null;
    try {
      const value = JSON.parse(fs.readFileSync(path.join(this.credentialDir, row.credential_ref), 'utf8'));
      if (value.deviceId !== normDeviceId || value.tokenId !== row.token_id ||
          hash(value.token) !== row.token_hash) return null;
      return {tokenId: row.token_id, token: value.token};
    } catch { return null; }
  }

  readStagedServiceCredential(setupId, deviceId) {
    const normSetupId = normalizeUuid(setupId);
    const normDeviceId = normalizeHex32(deviceId);
    const row = normSetupId && normDeviceId ? this.stagedServiceGet.get(normSetupId, normDeviceId) : null;
    if (!row || !isValidCredRef(row.credential_ref)) return null;
    try {
      const value = JSON.parse(fs.readFileSync(path.join(this.credentialDir, row.credential_ref), 'utf8'));
      if (value.deviceId !== normDeviceId || value.tokenId !== row.token_id || hash(value.token) !== row.token_hash) return null;
      return {tokenId: row.token_id, token: value.token};
    } catch { return null; }
  }

  pruneCredentialFiles() {
    const retained = new Set([
      ...this.database.prepare('SELECT credential_ref FROM service_credentials').all(),
      ...this.database.prepare('SELECT credential_ref FROM staged_service_credentials').all(),
    ].map((row) => row.credential_ref));
    const pendingBaks = new Set(
      this.database.prepare('SELECT bak_ref FROM pending_file_migrations').all().map((row) => row.bak_ref)
    );
    for (const name of fs.readdirSync(this.credentialDir)) {
      if (name.endsWith('.migbak')) {
        if (!pendingBaks.has(name)) {
          try { fs.unlinkSync(path.join(this.credentialDir, name)); } catch { /* 逐项清理 */ }
        }
        continue;
      }
      if (!/^[a-zA-Z0-9._-]+(?:\.json|\.tmp)$/.test(name)) continue;
      if (name.endsWith('.tmp') || (name.endsWith('.json') && !retained.has(name))) {
        try { fs.unlinkSync(path.join(this.credentialDir, name)); } catch { /* 逐项清理 */ }
      }
    }
  }

  issueAppCredential({appInstanceId, deviceId, name = 'MimiVent App', now = Date.now()}) {
    const normAppId = normalizeHex32(appInstanceId);
    const normDeviceId = normalizeHex32(deviceId);
    if (!normAppId || !normDeviceId) return null;
    const existing = this.database.prepare(
      'SELECT COUNT(*) AS count FROM app_credentials WHERE device_id=? AND revoked_at IS NULL')
      .get(normDeviceId).count;
    const sameInstance = this.appGet.get(normAppId, normDeviceId);
    if (existing >= 32 && (!sameInstance || sameInstance.revoked_at !== null)) {
      throw Object.assign(new Error('APP_LIMIT_REACHED'), {status: 409});
    }
    const token = opaqueToken();
    // 角色字段保留在 SQLite 中兼容已有数据库，但不再区分管理员和普通手机。
    const role = 'control';
    this.appPut.run(normAppId, normDeviceId, hash(token), role, String(name).slice(0, 80), now);
    return {appInstanceId: normAppId, appToken: token, role};
  }

  authenticateApp(request, deviceId) {
    const match = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(request.headers.authorization ?? '');
    const appInstanceId = normalizeHex32(request.headers['x-app-instance-id']);
    const normDeviceId = normalizeHex32(deviceId);
    if (!match || !appInstanceId || !normDeviceId) return {error: 'AUTH_REQUIRED', status: 401};
    const entry = this.appGet.get(appInstanceId, normDeviceId);
    if (!entry || entry.revoked_at !== null ||
        !crypto.timingSafeEqual(Buffer.from(entry.token_hash, 'hex'), Buffer.from(hash(match[1]), 'hex'))) {
      return {error: 'INVALID_BEARER', status: 403};
    }
    return {entry};
  }

  createInvite({deviceId, createdByAppInstanceId, expiresAt, now = Date.now()}) {
    const normDeviceId = normalizeHex32(deviceId);
    const normCreator = normalizeHex32(createdByAppInstanceId);
    if (!normDeviceId || !normCreator) return null;
    const inviteCode = opaqueToken();
    this.invitePut.run(hash(inviteCode), normDeviceId, expiresAt, normCreator);
    return {inviteCode, expiresAt};
  }

  redeemInvite({inviteCode, appInstanceId, name = 'MimiVent App', now = Date.now()}) {
    const normAppId = normalizeHex32(appInstanceId);
    if (!/^[A-Za-z0-9_-]{43}$/.test(inviteCode ?? '') || !normAppId) return null;
    const inviteHash = hash(inviteCode);
    const invite = this.inviteGet.get(inviteHash);
    if (!invite || invite.used_at !== null || invite.expires_at <= now) return null;
    const normDeviceId = normalizeHex32(invite.device_id);
    if (!normDeviceId) return null;
    const activeApps = this.database.prepare(
      'SELECT COUNT(*) AS count FROM app_credentials WHERE device_id=? AND revoked_at IS NULL')
      .get(normDeviceId).count;
    const sameInstance = this.appGet.get(normAppId, normDeviceId);
    if (activeApps >= 32 && (!sameInstance || sameInstance.revoked_at !== null)) {
      throw Object.assign(new Error('APP_LIMIT_REACHED'), {status: 409});
    }
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const consumed = this.inviteConsume.run(now, inviteHash);
      if (Number(consumed.changes) !== 1) { this.database.exec('ROLLBACK'); return null; }
      const issued = this.issueAppCredential({appInstanceId: normAppId, deviceId: normDeviceId,
        role: 'control', name, now});
      if (!issued) throw new Error('APP_CREDENTIAL_ISSUE_FAILED');
      this.database.exec('COMMIT');
      return {deviceId: normDeviceId, ...issued};
    } catch (error) { this.database.exec('ROLLBACK'); throw error; }
  }

  #tableExists(name) {
    return Boolean(this.database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
  }

  #applyPendingFileMigrations() {
    const rows = this.database.prepare('SELECT id, old_ref, target_ref, bak_ref FROM pending_file_migrations ORDER BY id').all();
    const deleteRow = this.database.prepare('DELETE FROM pending_file_migrations WHERE id=?');
    const findSvcByRef = this.database.prepare(
      'SELECT device_id, token_id, token_hash FROM service_credentials WHERE credential_ref=?'
    );
    const findStagedByRef = this.database.prepare(
      'SELECT device_id, token_id, token_hash FROM staged_service_credentials WHERE credential_ref=?'
    );
    for (const row of rows) {
      if (!isValidCredRef(row.old_ref) || !isValidCredRef(row.target_ref) || !isValidMigBakRef(row.bak_ref)) {
        throw new Error('MIGRATION_ID_CONFLICT: invalid pending_file_migrations entry');
      }
      const bakPath = path.join(this.credentialDir, row.bak_ref);
      const oldPath = path.join(this.credentialDir, row.old_ref);
      const targetPath = path.join(this.credentialDir, row.target_ref);
      if (fs.existsSync(bakPath)) {
        const content = fs.readFileSync(bakPath, 'utf8');
        const temp = `${targetPath}.${crypto.randomBytes(8).toString('hex')}.tmp`;
        const fd = fs.openSync(temp, 'wx', 0o600);
        try { fs.writeFileSync(fd, content, 'utf8'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        // DB 已提交切换到 target_ref 且持久化 .migbak 已落盘，此时可安全替换大小写同名或旧引用。
        if (row.old_ref !== row.target_ref && row.old_ref.toLowerCase() === row.target_ref.toLowerCase() && fs.existsSync(oldPath)) {
          fs.unlinkSync(oldPath);
        }
        fs.renameSync(temp, targetPath);
        const dirFd = fs.openSync(this.credentialDir, 'r');
        try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
      } else {
        // 备份缺失时绝不直接删除迁移日志或旧文件；必须确认目标文件已在盘上且与数据库当前凭据完全匹配。
        const dbRow = findSvcByRef.get(row.target_ref) ?? findStagedByRef.get(row.target_ref);
        if (!dbRow || !fs.existsSync(targetPath)) {
          throw new Error(`MIGRATION_ID_CONFLICT: missing migration backup and target ${row.target_ref}`);
        }
        let parsed;
        try { parsed = JSON.parse(fs.readFileSync(targetPath, 'utf8')); } catch {
          throw new Error(`MIGRATION_ID_CONFLICT: unreadable migration target ${row.target_ref}`);
        }
        const fileDev = normalizeHex32(parsed?.deviceId);
        const fileTok = normalizeHex32(parsed?.tokenId);
        const expectedDev = normalizeHex32(dbRow.device_id);
        const expectedTok = normalizeHex32(dbRow.token_id);
        if (!fileDev || !fileTok || !expectedDev || !expectedTok ||
            fileDev !== expectedDev || fileTok !== expectedTok ||
            typeof parsed?.token !== 'string' || hash(parsed.token) !== dbRow.token_hash) {
          throw new Error(`MIGRATION_ID_CONFLICT: migration target mismatch ${row.target_ref}`);
        }
      }
      deleteRow.run(row.id);
      if (row.old_ref.toLowerCase() !== row.target_ref.toLowerCase() && fs.existsSync(oldPath)) {
        try { fs.unlinkSync(oldPath); } catch { /* 启动清理兜底 */ }
      }
      try { fs.unlinkSync(bakPath); } catch { /* 清理完成备份 */ }
    }
  }

  #migrateSchemaAndNormalizeIds() {
    const appColumns = this.database.prepare('PRAGMA table_info(app_credentials)').all();
    const pkCols = appColumns.filter((col) => col.pk > 0).map((col) => col.name);
    const needsCompositePk = !(pkCols.length === 2 && pkCols.includes('device_id') && pkCols.includes('app_instance_id'));

    const appRows = this.database.prepare('SELECT * FROM app_credentials').all();
    const serviceRows = this.database.prepare('SELECT * FROM service_credentials').all();
    const stagedRows = this.database.prepare('SELECT * FROM staged_service_credentials').all();
    const sessionRows = this.database.prepare('SELECT * FROM setup_sessions').all();
    const windowRows = this.database.prepare('SELECT * FROM setup_windows').all();
    const inviteRows = this.database.prepare('SELECT * FROM app_invites').all();
    const readGrantRows = this.#tableExists('read_grants') ? this.database.prepare('SELECT * FROM read_grants').all() : [];
    const snapshotRows = this.#tableExists('state_snapshots') ? this.database.prepare('SELECT * FROM state_snapshots').all() : [];

    const hasUpperCase = [
      ...appRows.flatMap((r) => [r.app_instance_id, r.device_id]),
      ...serviceRows.flatMap((r) => [r.device_id, r.token_id, r.setup_id, r.credential_ref]),
      ...stagedRows.flatMap((r) => [r.setup_id, r.device_id, r.token_id, r.credential_ref]),
      ...sessionRows.flatMap((r) => [r.setup_id, r.app_instance_id, r.device_id]),
      ...windowRows.map((r) => r.setup_id),
      ...inviteRows.flatMap((r) => [r.device_id, r.created_by]),
      ...readGrantRows.flatMap((r) => [r.device_id, r.token_id]),
      ...snapshotRows.map((r) => r.device_id),
    ].some((val) => typeof val === 'string' && val !== val.toLowerCase());

    if (!needsCompositePk && !hasUpperCase) return;

    // 1. 冲突检测：先校验同身份大小写碰撞，绝不静默覆盖不一致的授权。
    const appByLower = new Map();
    const appMap = new Map();
    for (const row of appRows) {
      const normDev = normalizeHex32(row.device_id);
      const normApp = normalizeHex32(row.app_instance_id);
      if (!normDev || !normApp) throw new Error('MIGRATION_ID_CONFLICT: invalid app_credentials id');
      const seenApp = appByLower.get(normApp);
      if (seenApp && seenApp.rawApp !== row.app_instance_id &&
          (seenApp.normDev !== normDev || seenApp.token_hash !== row.token_hash || seenApp.revoked_at !== row.revoked_at)) {
        throw new Error('MIGRATION_ID_CONFLICT: app_credentials case-variant collision');
      }
      if (!seenApp) {
        appByLower.set(normApp, {rawApp: row.app_instance_id, normDev, token_hash: row.token_hash, revoked_at: row.revoked_at});
      }
      const key = `${normDev}:${normApp}`;
      const existing = appMap.get(key);
      if (existing && (existing.token_hash !== row.token_hash || existing.revoked_at !== row.revoked_at)) {
        throw new Error('MIGRATION_ID_CONFLICT: app_credentials case collision');
      }
      appMap.set(key, {...row, device_id: normDev, app_instance_id: normApp});
    }

    const svcMap = new Map();
    for (const row of serviceRows) {
      const normDev = normalizeHex32(row.device_id);
      const normTok = normalizeHex32(row.token_id);
      const normSetup = normalizeUuid(row.setup_id);
      if (!normDev || !normTok || !normSetup) throw new Error('MIGRATION_ID_CONFLICT: invalid service_credentials id');
      const existing = svcMap.get(normDev);
      if (existing && (existing.token_id !== normTok || existing.token_hash !== row.token_hash)) {
        throw new Error('MIGRATION_ID_CONFLICT: service_credentials case collision');
      }
      svcMap.set(normDev, {...row, device_id: normDev, token_id: normTok, setup_id: normSetup});
    }

    const stagedMap = new Map();
    for (const row of stagedRows) {
      const normSetup = normalizeUuid(row.setup_id);
      const normDev = normalizeHex32(row.device_id);
      const normTok = normalizeHex32(row.token_id);
      if (!normSetup || !normDev || !normTok) throw new Error('MIGRATION_ID_CONFLICT: invalid staged_service_credentials id');
      const existing = stagedMap.get(normSetup);
      if (existing && (existing.device_id !== normDev || existing.token_id !== normTok || existing.token_hash !== row.token_hash)) {
        throw new Error('MIGRATION_ID_CONFLICT: staged_service_credentials case collision');
      }
      stagedMap.set(normSetup, {...row, setup_id: normSetup, device_id: normDev, token_id: normTok});
    }

    const sessionMap = new Map();
    for (const row of sessionRows) {
      const normSetup = normalizeUuid(row.setup_id);
      const normApp = normalizeHex32(row.app_instance_id);
      const normDev = row.device_id == null ? null : normalizeHex32(row.device_id);
      if (!normSetup || !normApp || (row.device_id != null && !normDev)) {
        throw new Error('MIGRATION_ID_CONFLICT: invalid setup_sessions id');
      }
      const existing = sessionMap.get(normSetup);
      if (existing && (existing.session_hash !== row.session_hash || existing.app_instance_id !== normApp || existing.device_id !== normDev)) {
        throw new Error('MIGRATION_ID_CONFLICT: setup_sessions case collision');
      }
      sessionMap.set(normSetup, {...row, setup_id: normSetup, app_instance_id: normApp, device_id: normDev});
    }

    const windowMap = new Map();
    for (const row of windowRows) {
      const normSetup = normalizeUuid(row.setup_id);
      if (!normSetup) throw new Error('MIGRATION_ID_CONFLICT: invalid setup_windows id');
      const existing = windowMap.get(normSetup);
      if (existing && existing.secret_hash !== row.secret_hash) {
        throw new Error('MIGRATION_ID_CONFLICT: setup_windows case collision');
      }
      windowMap.set(normSetup, {...row, setup_id: normSetup});
    }

    const grantMap = new Map();
    for (const row of readGrantRows) {
      const normDev = normalizeHex32(row.device_id);
      const normTok = normalizeHex32(row.token_id);
      if (!normDev || !normTok) throw new Error('MIGRATION_ID_CONFLICT: invalid read_grants id');
      const key = `${normDev}:${normTok}`;
      const existing = grantMap.get(key);
      if (existing && existing.token_hash !== row.token_hash) {
        throw new Error('MIGRATION_ID_CONFLICT: read_grants case collision');
      }
      grantMap.set(key, {...row, device_id: normDev, token_id: normTok});
    }

    const snapMap = new Map();
    for (const row of snapshotRows) {
      const normDev = normalizeHex32(row.device_id);
      if (!normDev) throw new Error('MIGRATION_ID_CONFLICT: invalid state_snapshots id');
      const existing = snapMap.get(normDev);
      if (existing && existing.received_at === row.received_at && existing.payload !== row.payload) {
        throw new Error('MIGRATION_ID_CONFLICT: state_snapshots case collision');
      }
      if (!existing || row.received_at > existing.received_at) {
        snapMap.set(normDev, {...row, device_id: normDev});
      }
    }

    // 2. 在 DB 事务前只读取验证原文件并写入独立持久化 .migbak 备份（绝不移动或覆盖原文件）；
    // 只有 DB 事务提交并写入 pending_file_migrations 后，才执行磁盘目标文件切换。
    const stagedBakFiles = [];
    const pendingFileOps = [];
    const validateAndNormalizeCredFile = (filePath, row) => {
      const rawText = fs.readFileSync(filePath, 'utf8');
      let parsed;
      try { parsed = JSON.parse(rawText); } catch { throw new Error('MIGRATION_ID_CONFLICT: unreadable credential file'); }
      const fileDev = normalizeHex32(parsed?.deviceId);
      const fileTok = normalizeHex32(parsed?.tokenId);
      if (!fileDev || !fileTok || fileDev !== row.device_id || fileTok !== row.token_id ||
          typeof parsed?.token !== 'string' || hash(parsed.token) !== row.token_hash) {
        throw new Error('MIGRATION_ID_CONFLICT: credential file mismatch');
      }
      const normalizedContent = JSON.stringify({schemaVersion: 1, deviceId: row.device_id, tokenId: row.token_id, token: parsed.token});
      return {rawText, normalizedContent};
    };

    const prepareNormalizedFile = (row) => {
      if (!isValidCredRef(row.credential_ref)) {
        throw new Error('MIGRATION_ID_CONFLICT: invalid credential_ref');
      }
      const oldPath = path.join(this.credentialDir, row.credential_ref);
      const targetRef = `service-${row.device_id}-${row.setup_id}.json`;
      const targetPath = path.join(this.credentialDir, targetRef);
      const sourcePath = fs.existsSync(oldPath)
        ? oldPath
        : (fs.existsSync(targetPath) ? targetPath : null);
      if (!sourcePath) {
        throw new Error(`MIGRATION_ID_CONFLICT: missing credential file ${row.credential_ref}`);
      }
      const {rawText, normalizedContent} = validateAndNormalizeCredFile(sourcePath, row);
      const sourceRef = sourcePath === oldPath ? row.credential_ref : targetRef;
      if (targetRef !== row.credential_ref || targetRef !== sourceRef || normalizedContent !== rawText) {
        const bakRef = `.mig-${crypto.randomBytes(8).toString('hex')}-${targetRef}.migbak`;
        const bakPath = path.join(this.credentialDir, bakRef);
        const fd = fs.openSync(bakPath, 'wx', 0o600);
        try { fs.writeFileSync(fd, normalizedContent, 'utf8'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        const dirFd = fs.openSync(this.credentialDir, 'r');
        try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
        stagedBakFiles.push(bakPath);
        pendingFileOps.push({oldRef: sourceRef, targetRef, bakRef});
      }
      row.credential_ref = targetRef;
    };

    let dbCommitted = false;
    try {
      for (const row of svcMap.values()) prepareNormalizedFile(row);
      for (const row of stagedMap.values()) prepareNormalizedFile(row);

      // 3. 单事务重建 app_credentials 联合主键、归一化全表，并持久化待完成文件迁移日志。
      this.database.exec('BEGIN IMMEDIATE');
      try {
        if (needsCompositePk) {
          this.database.exec(`
            CREATE TABLE app_credentials_migrated (
              app_instance_id TEXT NOT NULL,
              device_id TEXT NOT NULL,
              token_hash TEXT NOT NULL,
              role TEXT NOT NULL CHECK (role IN ('admin', 'control')),
              name TEXT NOT NULL,
              created_at INTEGER NOT NULL,
              revoked_at INTEGER,
              PRIMARY KEY (device_id, app_instance_id)
            );
          `);
          const insertApp = this.database.prepare(
            'INSERT INTO app_credentials_migrated(app_instance_id, device_id, token_hash, role, name, created_at, revoked_at) VALUES(?, ?, ?, ?, ?, ?, ?)'
          );
          for (const row of appMap.values()) {
            insertApp.run(row.app_instance_id, row.device_id, row.token_hash, row.role, row.name, row.created_at, row.revoked_at);
          }
          this.database.exec('DROP TABLE app_credentials; ALTER TABLE app_credentials_migrated RENAME TO app_credentials;');
        } else {
          this.database.prepare('DELETE FROM app_credentials').run();
          const insertApp = this.database.prepare(
            'INSERT INTO app_credentials(app_instance_id, device_id, token_hash, role, name, created_at, revoked_at) VALUES(?, ?, ?, ?, ?, ?, ?)'
          );
          for (const row of appMap.values()) {
            insertApp.run(row.app_instance_id, row.device_id, row.token_hash, row.role, row.name, row.created_at, row.revoked_at);
          }
        }

        this.database.prepare('DELETE FROM service_credentials').run();
        const insertSvc = this.database.prepare(
          'INSERT INTO service_credentials(device_id, token_id, token_hash, credential_ref, setup_id, updated_at) VALUES(?, ?, ?, ?, ?, ?)'
        );
        for (const row of svcMap.values()) {
          insertSvc.run(row.device_id, row.token_id, row.token_hash, row.credential_ref, row.setup_id, row.updated_at);
        }

        this.database.prepare('DELETE FROM staged_service_credentials').run();
        const insertStaged = this.database.prepare(
          'INSERT INTO staged_service_credentials(setup_id, device_id, token_id, token_hash, credential_ref, updated_at) VALUES(?, ?, ?, ?, ?, ?)'
        );
        for (const row of stagedMap.values()) {
          insertStaged.run(row.setup_id, row.device_id, row.token_id, row.token_hash, row.credential_ref, row.updated_at);
        }

        this.database.prepare('DELETE FROM setup_sessions').run();
        const insertSess = this.database.prepare(
          'INSERT INTO setup_sessions(setup_id, session_hash, app_instance_id, device_id, stage, created_at, updated_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const row of sessionMap.values()) {
          insertSess.run(row.setup_id, row.session_hash, row.app_instance_id, row.device_id, row.stage, row.created_at, row.updated_at, row.expires_at);
        }

        this.database.prepare('DELETE FROM setup_windows').run();
        const insertWin = this.database.prepare(
          'INSERT INTO setup_windows(setup_id, secret_hash, expires_at, consumed_at) VALUES(?, ?, ?, ?)'
        );
        for (const row of windowMap.values()) {
          insertWin.run(row.setup_id, row.secret_hash, row.expires_at, row.consumed_at);
        }

        const updateInvite = this.database.prepare('UPDATE app_invites SET device_id=?, created_by=? WHERE invite_hash=?');
        for (const row of inviteRows) {
          const normDev = normalizeHex32(row.device_id);
          const normCreator = normalizeHex32(row.created_by);
          if (!normDev || !normCreator) throw new Error('MIGRATION_ID_CONFLICT: invalid app_invites id');
          updateInvite.run(normDev, normCreator, row.invite_hash);
        }

        if (this.#tableExists('read_grants')) {
          this.database.prepare('DELETE FROM read_grants').run();
          const insertGrant = this.database.prepare(
            'INSERT INTO read_grants(device_id, token_id, token_hash, issued_at, expires_at) VALUES(?, ?, ?, ?, ?)'
          );
          for (const row of grantMap.values()) {
            insertGrant.run(row.device_id, row.token_id, row.token_hash, row.issued_at, row.expires_at);
          }
        }

        if (this.#tableExists('state_snapshots')) {
          this.database.prepare('DELETE FROM state_snapshots').run();
          const insertSnap = this.database.prepare(
            'INSERT INTO state_snapshots(device_id, payload, received_at) VALUES(?, ?, ?)'
          );
          for (const row of snapMap.values()) {
            insertSnap.run(row.device_id, row.payload, row.received_at);
          }
        }

        const insertPendingFile = this.database.prepare(
          'INSERT INTO pending_file_migrations(old_ref, target_ref, bak_ref) VALUES(?, ?, ?)'
        );
        for (const op of pendingFileOps) {
          insertPendingFile.run(op.oldRef, op.targetRef, op.bakRef);
        }

        this.database.exec('COMMIT');
        dbCommitted = true;
      } catch (error) {
        this.database.exec('ROLLBACK');
        throw error;
      }

      this.#applyPendingFileMigrations();
    } catch (error) {
      // COMMIT 之前失败只清理未引用的暂存备份；COMMIT 之后必须保留 pending_file_migrations 和 .migbak 供重启恢复。
      if (!dbCommitted) {
        for (const bakPath of stagedBakFiles) {
          try { fs.unlinkSync(bakPath); } catch { /* 清理未提交备份 */ }
        }
      }
      throw error;
    }
  }
}
