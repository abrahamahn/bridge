import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { getVerificationPreset } from '../core/verifiers.js';
import type {
  AttachmentRef,
  AuditEvent,
  BindingDirection,
  BindingSide,
  BridgeMessage,
  CreateBindingInput,
  CreateHandoffInput,
  DeliveryState,
  DeliveryStatus,
  HandoffStatus,
  LiveAntigravityConversation,
  MessageKind,
  MessageRecipient,
  MessageSender,
  MobileDevice,
  SessionApp,
  SessionBinding,
  UpdateBindingInput,
  VerificationHandoff,
} from '../types.js';
import {
  flipDirection,
  getEndpointsForApp,
  messageTargetsSession,
  resolveMessageTargetSides,
} from '../core/endpoints.js';

export const MIGRATION_RECENT_WINDOW_MS = 60 * 60_000;

function nowIso(): string {
  return new Date().toISOString();
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function slugifyName(input: string): string {
  const cleaned = input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return cleaned || `pair-${crypto.randomBytes(3).toString('hex')}`;
}

export function sanitizeSessionTitle(input: string | null | undefined): string {
  const trimmed = String(input ?? '').trim();
  if (!trimmed) return '';
  const lower = trimmed.toLowerCase();
  if (
    lower === 'untitled' ||
    lower === '(untitled)' ||
    lower === 'unknown' ||
    /^conversation\s+[0-9a-f]{6,12}$/i.test(trimmed)
  ) {
    return '';
  }
  return trimmed;
}

export class BridgeStore {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  close(): void {
    this.db.close();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS bindings (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        antigravity_conversation_id TEXT NOT NULL,
        antigravity_title TEXT NOT NULL DEFAULT '',
        aside_session_id TEXT NOT NULL,
        aside_title TEXT NOT NULL DEFAULT '',
        direction TEXT NOT NULL DEFAULT 'bidirectional',
        agy_delivery_mode TEXT NOT NULL DEFAULT 'hybrid',
        aside_delivery_mode TEXT NOT NULL DEFAULT 'push_resume',
        status TEXT NOT NULL DEFAULT 'active',
        channel_token TEXT NOT NULL UNIQUE,
        expires_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_bindings_agy ON bindings(antigravity_conversation_id);
      CREATE INDEX IF NOT EXISTS idx_bindings_aside ON bindings(aside_session_id);
      CREATE INDEX IF NOT EXISTS idx_bindings_status ON bindings(status);

      CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        binding_id TEXT NOT NULL REFERENCES bindings(id) ON DELETE CASCADE,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'message',
        body TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        attachments_json TEXT NOT NULL DEFAULT '[]',
        delivery_status TEXT NOT NULL DEFAULT 'queued',
        delivery_detail TEXT,
        created_at TEXT NOT NULL,
        read_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_messages_binding ON messages(binding_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(binding_id, recipient, read_at);

      CREATE TABLE IF NOT EXISTS handoffs (
        id TEXT PRIMARY KEY,
        binding_id TEXT REFERENCES bindings(id) ON DELETE SET NULL,
        requester TEXT NOT NULL,
        requester_session_id TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'custom',
        title TEXT NOT NULL,
        instructions TEXT NOT NULL,
        target_app TEXT NOT NULL DEFAULT '',
        account_hint TEXT,
        challenge_code TEXT,
        deep_link TEXT,
        response_mode TEXT NOT NULL DEFAULT 'note',
        redact_response INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        response_note TEXT,
        resolved_by TEXT,
        auto_resume_target TEXT NOT NULL DEFAULT 'requester',
        created_at TEXT NOT NULL,
        resolved_at TEXT,
        expires_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_handoffs_status ON handoffs(status, created_at DESC);

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        session_id TEXT,
        binding_id TEXT,
        allowed INTEGER NOT NULL,
        reason TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);

      CREATE TABLE IF NOT EXISTS mobile_devices (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_used_at TEXT,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS mobile_pair_codes (
        code TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS observed_agy_sessions (
        conversation_id TEXT PRIMARY KEY,
        title TEXT NOT NULL DEFAULT '',
        summary TEXT NOT NULL DEFAULT '',
        run_state TEXT NOT NULL DEFAULT 'RUN_STATE_IDLE',
        project_id TEXT,
        update_time TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS binding_digests (
        binding_id TEXT PRIMARY KEY REFERENCES bindings(id) ON DELETE CASCADE,
        goal TEXT NOT NULL DEFAULT '',
        decisions_json TEXT NOT NULL DEFAULT '[]',
        open_questions_json TEXT NOT NULL DEFAULT '[]',
        blockers_json TEXT NOT NULL DEFAULT '[]',
        next_actions_json TEXT NOT NULL DEFAULT '{}',
        pinned INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS session_aliases (
        app TEXT NOT NULL,
        session_id TEXT NOT NULL,
        title TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (app, session_id)
      );

      CREATE TABLE IF NOT EXISTS binding_rate_state (
        binding_id TEXT PRIMARY KEY REFERENCES bindings(id) ON DELETE CASCADE,
        auto_hop_count INTEGER NOT NULL DEFAULT 0,
        hourly_send_limit INTEGER,
        deliberate_send_ts_json TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS aside_turn_owners (
        aside_session_id TEXT PRIMARY KEY,
        binding_id TEXT NOT NULL,
        message_id TEXT,
        suppress_auto_relay INTEGER NOT NULL DEFAULT 0,
        baseline_revision INTEGER,
        baseline_answer TEXT,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS aside_answered_messages (
        message_id TEXT PRIMARY KEY,
        aside_session_id TEXT NOT NULL,
        binding_id TEXT NOT NULL,
        answered_at TEXT NOT NULL
      );
    `);

    this.migrateEndpointAppColumns();
    this.deduplicatePairBindings();
    this.db.exec('DROP INDEX IF EXISTS idx_bindings_unique_pair;');
    this.db.exec(
      'CREATE UNIQUE INDEX IF NOT EXISTS idx_bindings_unique_endpoints ON bindings(left_app, antigravity_conversation_id, right_app, aside_session_id);',
    );
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_bindings_left_app ON bindings(left_app, antigravity_conversation_id);',
    );
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_bindings_right_app ON bindings(right_app, aside_session_id);',
    );
    this.migrateDeliveryQueueColumns();
  }

  private migrateEndpointAppColumns(): void {
    const cols = this.db
      .prepare('PRAGMA table_info(bindings)')
      .all() as Array<{ name: string }>;
    const existing = new Set(cols.map((c) => c.name));
    if (!existing.has('left_app')) {
      this.db.exec(
        "ALTER TABLE bindings ADD COLUMN left_app TEXT NOT NULL DEFAULT 'antigravity'",
      );
    }
    if (!existing.has('right_app')) {
      this.db.exec(
        "ALTER TABLE bindings ADD COLUMN right_app TEXT NOT NULL DEFAULT 'aside'",
      );
    }
    if (!existing.has('invalid_reason')) {
      this.db.exec('ALTER TABLE bindings ADD COLUMN invalid_reason TEXT');
    }
  }

  /**
   * Q1 migration: adds persistent delivery queue columns to `messages` idempotently.
   * Only recent unread `queued` rows (created within the last 1 hour) are auto-queued
   * on boot; older rows are marked `failed` ("stale, use Retry to send") silently with
   * no per-row alert spam.
   */
  private migrateDeliveryQueueColumns(): void {
    const cols = this.db
      .prepare('PRAGMA table_info(messages)')
      .all() as Array<{ name: string }>;
    const existing = new Set(cols.map((c) => c.name));
    if (!existing.has('delivery_state')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN delivery_state TEXT');
    }
    if (!existing.has('attempts')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0');
    }
    if (!existing.has('queued_at')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN queued_at INTEGER');
    }
    if (!existing.has('next_attempt_at')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN next_attempt_at INTEGER');
    }
    if (!existing.has('handed_off_rev')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN handed_off_rev INTEGER');
    }
    if (!existing.has('handed_off_at')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN handed_off_at INTEGER');
    }
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_messages_delivery_queue ON messages(delivery_state, next_attempt_at, created_at);',
    );
    const nowMs = Date.now();
    const recentCutoffIso = new Date(nowMs - MIGRATION_RECENT_WINDOW_MS).toISOString();

    // 1. Recent legacy unread `queued` rows (<= 1h old) enter the active DeliveryWorker queue
    //    with `queued_at = nowMs` so they get a full 10-min retry window instead of failing on attempt 1.
    this.db
      .prepare(
        `UPDATE messages
         SET delivery_state = 'queued',
             queued_at = COALESCE(queued_at, ?),
             next_attempt_at = COALESCE(next_attempt_at, ?)
         WHERE delivery_state IS NULL
           AND delivery_status = 'queued'
           AND read_at IS NULL
           AND recipient IN ('aside', 'antigravity', 'both')
           AND created_at >= ?`,
      )
      .run(nowMs, nowMs, recentCutoffIso);

    // 2. Stale legacy unread `queued` rows (> 1h old) are marked failed silently (no per-row alerts)
    //    so days-old messages are NEVER auto-resumed into agent sessions on upgrade.
    this.db
      .prepare(
        `UPDATE messages
         SET delivery_state = 'failed',
             delivery_status = 'failed',
             next_attempt_at = NULL,
             delivery_detail = 'stale, use Retry to send'
         WHERE delivery_state IS NULL
           AND delivery_status = 'queued'
           AND read_at IS NULL
           AND recipient IN ('aside', 'antigravity', 'both')
           AND created_at < ?`,
      )
      .run(recentCutoffIso);

    // 3. Upgrade guard for any DB briefly opened before `queued_at` existed:
    //    mark untouched >1h queued rows stale, and backfill `queued_at` on active rows.
    this.db
      .prepare(
        `UPDATE messages
         SET delivery_state = 'failed',
             delivery_status = 'failed',
             next_attempt_at = NULL,
             delivery_detail = 'stale, use Retry to send'
         WHERE delivery_state = 'queued'
           AND queued_at IS NULL
           AND attempts = 0
           AND read_at IS NULL
           AND recipient IN ('aside', 'antigravity', 'both')
           AND created_at < ?`,
      )
      .run(recentCutoffIso);
    this.db
      .prepare(
        `UPDATE messages
         SET queued_at = ?
         WHERE delivery_state IN ('queued', 'handed_off')
           AND queued_at IS NULL`,
      )
      .run(nowMs);

    this.db
      .prepare(
        `UPDATE messages
         SET delivery_state = 'delivered'
         WHERE delivery_state IS NULL
           AND (delivery_status IN ('delivered', 'delivered_push', 'read') OR read_at IS NOT NULL)`,
      )
      .run();
    this.db
      .prepare(
        `UPDATE messages
         SET delivery_state = 'failed'
         WHERE delivery_state IS NULL AND delivery_status = 'failed'`,
      )
      .run();
  }

  /**
   * Collapses any historical duplicate rows linking the exact same
   * (antigravity_conversation_id, aside_session_id) pair, preserving messages
   * and handoffs by re-pointing them to the surviving binding (preferring active
   * rows with existing messages, then the earliest created binding).
   */
  private deduplicatePairBindings(): void {
    const dupPairs = this.db
      .prepare(
        `SELECT left_app, antigravity_conversation_id, right_app, aside_session_id
         FROM bindings
         GROUP BY left_app, antigravity_conversation_id, right_app, aside_session_id
         HAVING COUNT(*) > 1`,
      )
      .all() as Array<{
      left_app: string;
      antigravity_conversation_id: string;
      right_app: string;
      aside_session_id: string;
    }>;

    if (dupPairs.length === 0) return;

    this.db.exec('BEGIN');
    try {
      for (const pair of dupPairs) {
        const rows = this.db
          .prepare(
            `SELECT b.*,
                    (SELECT COUNT(*) FROM messages m WHERE m.binding_id = b.id) AS msg_count
             FROM bindings b
             WHERE b.left_app = ? AND b.antigravity_conversation_id = ?
               AND b.right_app = ? AND b.aside_session_id = ?
             ORDER BY
               CASE b.status WHEN 'active' THEN 0 WHEN 'paused' THEN 1 ELSE 2 END ASC,
               msg_count DESC,
               b.created_at ASC`,
          )
          .all(
            pair.left_app,
            pair.antigravity_conversation_id,
            pair.right_app,
            pair.aside_session_id,
          ) as Array<Record<string, unknown>>;

        if (rows.length <= 1) continue;
        const keeper = rows[0];
        const keeperId = String(keeper.id);
        let keeperAgyTitle = String(keeper.antigravity_title ?? '');
        let keeperAsideTitle = String(keeper.aside_title ?? '');

        for (let i = 1; i < rows.length; i++) {
          const dup = rows[i];
          const dupId = String(dup.id);
          if (!keeperAgyTitle && dup.antigravity_title) {
            keeperAgyTitle = String(dup.antigravity_title);
          }
          if (!keeperAsideTitle && dup.aside_title) {
            keeperAsideTitle = String(dup.aside_title);
          }
          this.db
            .prepare('UPDATE messages SET binding_id = ? WHERE binding_id = ?')
            .run(keeperId, dupId);
          this.db
            .prepare('UPDATE handoffs SET binding_id = ? WHERE binding_id = ?')
            .run(keeperId, dupId);
          this.db.prepare('DELETE FROM bindings WHERE id = ?').run(dupId);
        }

        this.db
          .prepare(
            'UPDATE bindings SET antigravity_title = ?, aside_title = ?, updated_at = ? WHERE id = ?',
          )
          .run(keeperAgyTitle, keeperAsideTitle, nowIso(), keeperId);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  // ---------- Bindings ----------

  private mapBinding(row: Record<string, unknown>): SessionBinding {
    const leftApp: SessionApp =
      row.left_app === 'aside' ? 'aside' : 'antigravity';
    const rightApp: SessionApp =
      row.right_app === 'antigravity' ? 'antigravity' : 'aside';
    const leftSessionId = String(row.antigravity_conversation_id);
    const leftTitle = String(row.antigravity_title ?? '');
    const rightSessionId = String(row.aside_session_id);
    const rightTitle = String(row.aside_title ?? '');
    return {
      id: String(row.id),
      name: String(row.name),
      leftApp,
      leftSessionId,
      leftTitle,
      rightApp,
      rightSessionId,
      rightTitle,
      antigravityConversationId: leftSessionId,
      antigravityTitle: leftTitle,
      asideSessionId: rightSessionId,
      asideTitle: rightTitle,
      direction: row.direction as SessionBinding['direction'],
      agyDeliveryMode: row.agy_delivery_mode as SessionBinding['agyDeliveryMode'],
      asideDeliveryMode: row.aside_delivery_mode as SessionBinding['asideDeliveryMode'],
      status: row.status as SessionBinding['status'],
      invalidReason: row.invalid_reason ? String(row.invalid_reason) : null,
      channelToken: String(row.channel_token),
      expiresAt: row.expires_at ? String(row.expires_at) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  private normalizePairInput(input: {
    leftApp?: SessionApp;
    leftSessionId?: string;
    leftTitle?: string;
    rightApp?: SessionApp;
    rightSessionId?: string;
    rightTitle?: string;
    antigravityConversationId?: string;
    antigravityTitle?: string;
    asideSessionId?: string;
    asideTitle?: string;
    direction?: BindingDirection;
  }): {
    leftApp: SessionApp;
    leftSessionId: string;
    leftTitle: string;
    rightApp: SessionApp;
    rightSessionId: string;
    rightTitle: string;
    direction?: BindingDirection;
  } {
    let leftApp: SessionApp =
      input.leftApp === 'aside' ? 'aside' : 'antigravity';
    let rightApp: SessionApp =
      input.rightApp === 'antigravity' ? 'antigravity' : 'aside';
    let leftSessionId = (
      input.leftSessionId ??
      input.antigravityConversationId ??
      ''
    ).trim();
    let rightSessionId = (
      input.rightSessionId ??
      input.asideSessionId ??
      ''
    ).trim();
    let leftTitle = input.leftTitle ?? input.antigravityTitle ?? '';
    let rightTitle = input.rightTitle ?? input.asideTitle ?? '';
    let direction = input.direction;

    // Canonicalize cross-app pairs so Antigravity is always on left and Aside on right.
    if (leftApp === 'aside' && rightApp === 'antigravity') {
      [leftApp, rightApp] = ['antigravity', 'aside'];
      [leftSessionId, rightSessionId] = [rightSessionId, leftSessionId];
      [leftTitle, rightTitle] = [rightTitle, leftTitle];
      if (direction) {
        direction = flipDirection(direction);
      }
    }

    return {
      leftApp,
      leftSessionId,
      leftTitle,
      rightApp,
      rightSessionId,
      rightTitle,
      direction,
    };
  }

  getBindingBySessionPair(
    leftId: string,
    rightId: string,
    leftApp: SessionApp = 'antigravity',
    rightApp: SessionApp = 'aside',
  ): SessionBinding | null {
    const norm = this.normalizePairInput({
      leftApp,
      leftSessionId: leftId,
      rightApp,
      rightSessionId: rightId,
    });
    const direct = this.db
      .prepare(
        `SELECT * FROM bindings
         WHERE left_app = ? AND antigravity_conversation_id = ?
           AND right_app = ? AND aside_session_id = ?`,
      )
      .get(
        norm.leftApp,
        norm.leftSessionId,
        norm.rightApp,
        norm.rightSessionId,
      ) as Record<string, unknown> | undefined;
    if (direct) return this.mapBinding(direct);

    // For same-app pairs, treat (A, B) and (B, A) as the same channel
    if (norm.leftApp === norm.rightApp) {
      const swapped = this.db
        .prepare(
          `SELECT * FROM bindings
           WHERE left_app = ? AND antigravity_conversation_id = ?
             AND right_app = ? AND aside_session_id = ?`,
        )
        .get(
          norm.leftApp,
          norm.rightSessionId,
          norm.rightApp,
          norm.leftSessionId,
        ) as Record<string, unknown> | undefined;
      if (swapped) return this.mapBinding(swapped);
    }
    return null;
  }

  createBinding(input: CreateBindingInput): SessionBinding {
    const norm = this.normalizePairInput(input);
    const { leftApp, leftSessionId, rightApp, rightSessionId } = norm;
    if (!leftSessionId || !rightSessionId) {
      throw new Error('Both session IDs are required to create a binding.');
    }
    if (leftApp === rightApp && leftSessionId === rightSessionId) {
      throw new Error('Cannot bind a session to itself.');
    }

    // Enforce one binding per session pair:
    // if this pair already exists, update & activate it in place instead of spawning duplicates.
    const existing = this.getBindingBySessionPair(
      leftSessionId,
      rightSessionId,
      leftApp,
      rightApp,
    );
    if (existing) {
      const isSwapped =
        leftApp === rightApp &&
        existing.leftSessionId === rightSessionId &&
        existing.rightSessionId === leftSessionId;
      const incomingLeftTitle = isSwapped ? norm.rightTitle : norm.leftTitle;
      const incomingRightTitle = isSwapped ? norm.leftTitle : norm.rightTitle;
      const incomingDirection =
        norm.direction && isSwapped
          ? flipDirection(norm.direction)
          : norm.direction;

      // Preserve original expiresAt when expiresInMinutes is omitted; require explicit null/0 to switch to permanent.
      const expiresAt =
        input.expiresInMinutes !== undefined
          ? input.expiresInMinutes && input.expiresInMinutes > 0
            ? new Date(Date.now() + input.expiresInMinutes * 60_000).toISOString()
            : null
          : existing.expiresAt;
      const isAlreadyExpired =
        expiresAt !== null && new Date(expiresAt).getTime() <= Date.now();
      const nextStatus = isAlreadyExpired ? 'paused' : 'active';

      let nextName = existing.name;
      if (input.name?.trim()) {
        const candidate = slugifyName(input.name.trim());
        const nameOwner = this.getBindingByName(candidate);
        if (!nameOwner || nameOwner.id === existing.id) {
          nextName = candidate;
        }
      }

      const nextToken =
        existing.status === 'revoked' || existing.status === 'invalid'
          ? `ch_${crypto.randomBytes(20).toString('hex')}`
          : existing.channelToken;

      this.db
        .prepare(
          `UPDATE bindings SET
            name = ?,
            antigravity_title = ?,
            aside_title = ?,
            direction = ?,
            agy_delivery_mode = ?,
            aside_delivery_mode = ?,
            status = ?,
            invalid_reason = NULL,
            channel_token = ?,
            expires_at = ?,
            updated_at = ?
          WHERE id = ?`,
        )
        .run(
          nextName,
          sanitizeSessionTitle(incomingLeftTitle) ||
            sanitizeSessionTitle(existing.leftTitle),
          sanitizeSessionTitle(incomingRightTitle) ||
            sanitizeSessionTitle(existing.rightTitle),
          incomingDirection ?? existing.direction,
          input.agyDeliveryMode ?? existing.agyDeliveryMode,
          input.asideDeliveryMode ?? existing.asideDeliveryMode,
          nextStatus,
          nextToken,
          expiresAt,
          nowIso(),
          existing.id,
        );

      return this.getBindingById(existing.id)!;
    }

    const id = `bnd_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const cleanLeftTitle = sanitizeSessionTitle(norm.leftTitle);
    const cleanRightTitle = sanitizeSessionTitle(norm.rightTitle);
    const baseName = slugifyName(
      input.name?.trim() ||
        `${cleanLeftTitle || leftSessionId.slice(0, 6)}-${cleanRightTitle || rightSessionId.slice(0, 6)}`,
    );
    let name = baseName;
    let suffix = 2;
    while (this.getBindingByName(name)) {
      name = `${baseName}-${suffix++}`;
    }

    const channelToken = `ch_${crypto.randomBytes(20).toString('hex')}`;
    const now = nowIso();
    const expiresAt =
      input.expiresInMinutes && input.expiresInMinutes > 0
        ? new Date(Date.now() + input.expiresInMinutes * 60_000).toISOString()
        : null;

    this.db
      .prepare(
        `INSERT INTO bindings (
          id, name, left_app, antigravity_conversation_id, antigravity_title,
          right_app, aside_session_id, aside_title, direction, agy_delivery_mode,
          aside_delivery_mode, status, channel_token, expires_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
      )
      .run(
        id,
        name,
        leftApp,
        leftSessionId,
        cleanLeftTitle,
        rightApp,
        rightSessionId,
        cleanRightTitle,
        norm.direction ?? 'bidirectional',
        input.agyDeliveryMode ?? 'hybrid',
        input.asideDeliveryMode ?? 'push_resume',
        channelToken,
        expiresAt,
        now,
        now,
      );

    return this.getBindingById(id)!;
  }

  getBindingById(id: string): SessionBinding | null {
    const row = this.db
      .prepare('SELECT * FROM bindings WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapBinding(row) : null;
  }

  getBindingByName(name: string): SessionBinding | null {
    const row = this.db
      .prepare('SELECT * FROM bindings WHERE name = ?')
      .get(name) as Record<string, unknown> | undefined;
    return row ? this.mapBinding(row) : null;
  }

  getBindingByIdOrName(idOrName: string): SessionBinding | null {
    const row = this.db
      .prepare('SELECT * FROM bindings WHERE id = ? OR name = ?')
      .get(idOrName, idOrName) as Record<string, unknown> | undefined;
    return row ? this.mapBinding(row) : null;
  }

  getBindingByChannelToken(token: string): SessionBinding | null {
    const row = this.db
      .prepare('SELECT * FROM bindings WHERE channel_token = ?')
      .get(token) as Record<string, unknown> | undefined;
    return row ? this.mapBinding(row) : null;
  }

  listBindings(filter?: {
    status?: string;
    antigravityConversationId?: string;
    asideSessionId?: string;
  }): SessionBinding[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (filter?.status) {
      clauses.push('status = ?');
      params.push(filter.status);
    }
    if (filter?.antigravityConversationId) {
      clauses.push(
        "((left_app = 'antigravity' AND antigravity_conversation_id = ?) OR (right_app = 'antigravity' AND aside_session_id = ?))",
      );
      params.push(
        filter.antigravityConversationId,
        filter.antigravityConversationId,
      );
    }
    if (filter?.asideSessionId) {
      clauses.push(
        "((left_app = 'aside' AND antigravity_conversation_id = ?) OR (right_app = 'aside' AND aside_session_id = ?))",
      );
      params.push(filter.asideSessionId, filter.asideSessionId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM bindings ${where} ORDER BY updated_at DESC`)
      .all(...params) as Record<string, unknown>[];
    return rows.map((row) => this.mapBinding(row));
  }

  updateBinding(id: string, patch: UpdateBindingInput): SessionBinding | null {
    const current = this.getBindingById(id);
    if (!current) return null;

    let nextName = current.name;
    if (patch.name !== undefined) {
      const trimmed = String(patch.name).trim();
      if (!trimmed) {
        throw new Error('Channel name cannot be empty.');
      }
      nextName = slugifyName(trimmed);
      const conflict = this.db
        .prepare('SELECT id FROM bindings WHERE name = ? AND id != ?')
        .get(nextName, id) as { id: string } | undefined;
      if (conflict) {
        throw new Error(`A channel named "${nextName}" already exists.`);
      }
    }

    const nextStatus = patch.status ?? current.status;
    const nextInvalidReason =
      patch.invalidReason !== undefined
        ? patch.invalidReason
        : nextStatus === 'active'
          ? null
          : current.invalidReason;

    const updatedAt = nowIso();
    this.db
      .prepare(
        `UPDATE bindings SET
          name = ?,
          antigravity_title = ?,
          aside_title = ?,
          direction = ?,
          agy_delivery_mode = ?,
          aside_delivery_mode = ?,
          status = ?,
          invalid_reason = ?,
          expires_at = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .run(
        nextName,
        (patch.leftTitle ?? patch.antigravityTitle) !== undefined
          ? sanitizeSessionTitle(patch.leftTitle ?? patch.antigravityTitle)
          : current.leftTitle,
        (patch.rightTitle ?? patch.asideTitle) !== undefined
          ? sanitizeSessionTitle(patch.rightTitle ?? patch.asideTitle)
          : current.rightTitle,
        patch.direction ?? current.direction,
        patch.agyDeliveryMode ?? current.agyDeliveryMode,
        patch.asideDeliveryMode ?? current.asideDeliveryMode,
        nextStatus,
        nextInvalidReason,
        patch.expiresAt !== undefined ? patch.expiresAt : current.expiresAt,
        updatedAt,
        id,
      );

    return this.getBindingById(id);
  }

  rotateChannelToken(id: string): SessionBinding | null {
    const current = this.getBindingById(id);
    if (!current) return null;
    const token = `ch_${crypto.randomBytes(20).toString('hex')}`;
    this.db
      .prepare('UPDATE bindings SET channel_token = ?, updated_at = ? WHERE id = ?')
      .run(token, nowIso(), id);
    return this.getBindingById(id);
  }

  /**
   * Closes and disconnects all currently active bindings (default: status='revoked')
   * and rotates their channel tokens so no prior session/token can keep communicating
   * after the app quits.
   */
  disconnectAllActiveBindings(
    targetStatus: 'revoked' | 'paused' = 'revoked',
  ): SessionBinding[] {
    const active = this.listBindings({ status: 'active' });
    if (active.length === 0) return [];
    const now = nowIso();
    const stmt = this.db.prepare(
      'UPDATE bindings SET status = ?, channel_token = ?, updated_at = ? WHERE id = ?',
    );
    this.db.exec('BEGIN');
    try {
      for (const b of active) {
        const freshToken = `ch_${crypto.randomBytes(20).toString('hex')}`;
        stmt.run(targetStatus, freshToken, now, b.id);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return active
      .map((b) => this.getBindingById(b.id))
      .filter((b): b is SessionBinding => Boolean(b));
  }

  deleteBinding(id: string): boolean {
    const result = this.db.prepare('DELETE FROM bindings WHERE id = ?').run(id);
    return result.changes > 0;
  }

  // ---------- Messages ----------

  private mapMessage(row: Record<string, unknown>): BridgeMessage {
    return {
      id: String(row.id),
      bindingId: String(row.binding_id),
      sender: row.sender as MessageSender,
      recipient: row.recipient as MessageRecipient,
      kind: row.kind as MessageKind,
      body: String(row.body),
      metadata: safeJsonParse<Record<string, unknown>>(
        row.metadata_json as string,
        {},
      ),
      attachments: safeJsonParse<AttachmentRef[]>(
        row.attachments_json as string,
        [],
      ),
      deliveryStatus: row.delivery_status as DeliveryStatus,
      deliveryDetail: row.delivery_detail ? String(row.delivery_detail) : null,
      deliveryState: row.delivery_state
        ? (String(row.delivery_state) as DeliveryState)
        : null,
      attempts: typeof row.attempts === 'number' ? row.attempts : Number(row.attempts ?? 0),
      queuedAt:
        row.queued_at !== null && row.queued_at !== undefined
          ? Number(row.queued_at)
          : null,
      nextAttemptAt:
        row.next_attempt_at !== null && row.next_attempt_at !== undefined
          ? Number(row.next_attempt_at)
          : null,
      handedOffRev:
        row.handed_off_rev !== null && row.handed_off_rev !== undefined
          ? Number(row.handed_off_rev)
          : null,
      handedOffAt:
        row.handed_off_at !== null && row.handed_off_at !== undefined
          ? Number(row.handed_off_at)
          : null,
      createdAt: String(row.created_at),
      readAt: row.read_at ? String(row.read_at) : null,
    };
  }

  createMessage(input: {
    bindingId: string;
    sender: MessageSender;
    recipient: MessageRecipient;
    kind?: MessageKind;
    body: string;
    metadata?: Record<string, unknown>;
    attachments?: AttachmentRef[];
    deliveryStatus?: DeliveryStatus;
    deliveryDetail?: string | null;
    deliveryState?: DeliveryState | null;
    attempts?: number;
    queuedAt?: number | null;
    nextAttemptAt?: number | null;
    handedOffRev?: number | null;
    handedOffAt?: number | null;
    createdAt?: string;
  }): BridgeMessage {
    const id = `msg_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const nowMs = Date.now();
    const now = input.createdAt ?? new Date(nowMs).toISOString();
    const deliveryStatus = input.deliveryStatus ?? 'queued';
    const deliveryState: DeliveryState | null =
      input.deliveryState !== undefined
        ? input.deliveryState
        : deliveryStatus === 'queued'
          ? 'queued'
          : deliveryStatus === 'handed_off'
            ? 'handed_off'
            : deliveryStatus === 'started'
              ? 'started'
              : deliveryStatus === 'failed'
                ? 'failed'
                : 'delivered';
    const queuedAt =
      input.queuedAt !== undefined
        ? input.queuedAt
        : deliveryState === 'queued'
          ? nowMs
          : null;
    const nextAttemptAt =
      input.nextAttemptAt !== undefined
        ? input.nextAttemptAt
        : deliveryState === 'queued'
          ? nowMs
          : null;
    this.db
      .prepare(
        `INSERT INTO messages (
          id, binding_id, sender, recipient, kind, body,
          metadata_json, attachments_json, delivery_status, delivery_detail,
          delivery_state, attempts, queued_at, next_attempt_at, handed_off_rev, handed_off_at,
          created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.bindingId,
        input.sender,
        input.recipient,
        input.kind ?? 'message',
        input.body,
        JSON.stringify(input.metadata ?? {}),
        JSON.stringify(input.attachments ?? []),
        deliveryStatus,
        input.deliveryDetail ?? null,
        deliveryState,
        input.attempts ?? 0,
        queuedAt,
        nextAttemptAt,
        input.handedOffRev ?? null,
        input.handedOffAt ?? null,
        now,
      );
    this.db
      .prepare('UPDATE bindings SET updated_at = ? WHERE id = ?')
      .run(now, input.bindingId);
    return this.getMessageById(id)!;
  }

  getMessageById(id: string): BridgeMessage | null {
    const row = this.db
      .prepare('SELECT * FROM messages WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapMessage(row) : null;
  }

  updateMessageDelivery(
    id: string,
    deliveryStatus: DeliveryStatus,
    deliveryDetail?: string | null,
  ): BridgeMessage | null {
    const state: DeliveryState =
      deliveryStatus === 'queued'
        ? 'queued'
        : deliveryStatus === 'handed_off'
          ? 'handed_off'
          : deliveryStatus === 'started'
            ? 'started'
            : deliveryStatus === 'failed'
              ? 'failed'
              : 'delivered';
    this.db
      .prepare(
        'UPDATE messages SET delivery_status = ?, delivery_state = ?, delivery_detail = ? WHERE id = ?',
      )
      .run(deliveryStatus, state, deliveryDetail ?? null, id);
    return this.getMessageById(id);
  }

  updateDelivery(
    id: string,
    patch: {
      deliveryState?: DeliveryState | null;
      deliveryStatus?: DeliveryStatus;
      attempts?: number;
      nextAttemptAt?: number | null;
      handedOffRev?: number | null;
      handedOffAt?: number | null;
      deliveryDetail?: string | null;
    },
  ): BridgeMessage | null {
    const current = this.getMessageById(id);
    if (!current) return null;
    const nextState =
      patch.deliveryState !== undefined ? patch.deliveryState : current.deliveryState;
    const nextStatus =
      patch.deliveryStatus ??
      (nextState ?? current.deliveryStatus);
    this.db
      .prepare(
        `UPDATE messages SET
          delivery_state = ?,
          delivery_status = ?,
          attempts = ?,
          next_attempt_at = ?,
          handed_off_rev = ?,
          handed_off_at = ?,
          delivery_detail = ?
        WHERE id = ?`,
      )
      .run(
        nextState,
        nextStatus,
        patch.attempts !== undefined ? patch.attempts : current.attempts,
        patch.nextAttemptAt !== undefined ? patch.nextAttemptAt : current.nextAttemptAt,
        patch.handedOffRev !== undefined ? patch.handedOffRev : current.handedOffRev,
        patch.handedOffAt !== undefined ? patch.handedOffAt : current.handedOffAt,
        patch.deliveryDetail !== undefined ? patch.deliveryDetail : current.deliveryDetail,
        id,
      );
    return this.getMessageById(id);
  }

  updateMessageMetadata(
    id: string,
    metadata: Record<string, unknown>,
  ): BridgeMessage | null {
    this.db
      .prepare('UPDATE messages SET metadata_json = ? WHERE id = ?')
      .run(JSON.stringify(metadata), id);
    return this.getMessageById(id);
  }

  /**
   * Lists all messages currently in the active delivery queue (`queued` or `handed_off`),
   * ordered strictly FIFO (`created_at ASC, rowid ASC`).
   */
  listPendingDeliveries(): BridgeMessage[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM messages
         WHERE delivery_state IN ('queued', 'handed_off')
         ORDER BY created_at ASC, rowid ASC`,
      )
      .all() as Record<string, unknown>[];
    return rows.map((row) => this.mapMessage(row));
  }

  listFailedDeliveries(limit = 30): BridgeMessage[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM messages
         WHERE delivery_state = 'failed' OR delivery_status = 'failed'
         ORDER BY created_at DESC, rowid DESC LIMIT ?`,
      )
      .all(limit) as Record<string, unknown>[];
    return rows.map((row) => this.mapMessage(row));
  }

  isHeldMessage(m: BridgeMessage): boolean {
    return Boolean(m.metadata?.heldReason) && m.deliveryState === null;
  }

  getBindingRateState(bindingId: string): {
    autoHopCount: number;
    hourlySendLimit: number | null;
    deliberateSendTimestamps: number[];
  } {
    const row = this.db
      .prepare('SELECT * FROM binding_rate_state WHERE binding_id = ?')
      .get(bindingId) as Record<string, unknown> | undefined;
    if (!row) {
      return {
        autoHopCount: 0,
        hourlySendLimit: null,
        deliberateSendTimestamps: [],
      };
    }
    const parsedTs = safeJsonParse<unknown[]>(
      String(row.deliberate_send_ts_json ?? '[]'),
      [],
    )
      .map((n) => Number(n))
      .filter((n) => Number.isFinite(n));
    return {
      autoHopCount: Math.max(0, Number(row.auto_hop_count ?? 0)),
      hourlySendLimit:
        row.hourly_send_limit !== null && row.hourly_send_limit !== undefined
          ? Number(row.hourly_send_limit)
          : null,
      deliberateSendTimestamps: parsedTs,
    };
  }

  saveBindingRateState(
    bindingId: string,
    state: {
      autoHopCount: number;
      hourlySendLimit: number | null;
      deliberateSendTimestamps: number[];
    },
  ): void {
    this.db
      .prepare(
        `INSERT INTO binding_rate_state (
          binding_id, auto_hop_count, hourly_send_limit, deliberate_send_ts_json, updated_at
        ) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(binding_id) DO UPDATE SET
          auto_hop_count = excluded.auto_hop_count,
          hourly_send_limit = excluded.hourly_send_limit,
          deliberate_send_ts_json = excluded.deliberate_send_ts_json,
          updated_at = excluded.updated_at`,
      )
      .run(
        bindingId,
        Math.max(0, Math.floor(state.autoHopCount)),
        state.hourlySendLimit !== null ? Math.max(1, Math.floor(state.hourlySendLimit)) : null,
        JSON.stringify(state.deliberateSendTimestamps),
        nowIso(),
      );
  }

  setAsideTurnOwner(input: {
    asideSessionId: string;
    bindingId: string;
    messageId?: string | null;
    suppressAutoRelay: boolean;
    baselineRevision?: number | null;
    baselineAnswer?: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO aside_turn_owners (
          aside_session_id, binding_id, message_id, suppress_auto_relay,
          baseline_revision, baseline_answer, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(aside_session_id) DO UPDATE SET
          binding_id = excluded.binding_id,
          message_id = excluded.message_id,
          suppress_auto_relay = excluded.suppress_auto_relay,
          baseline_revision = excluded.baseline_revision,
          baseline_answer = excluded.baseline_answer,
          updated_at = excluded.updated_at`,
      )
      .run(
        input.asideSessionId,
        input.bindingId,
        input.messageId ?? null,
        input.suppressAutoRelay ? 1 : 0,
        input.baselineRevision ?? null,
        input.baselineAnswer ?? null,
        nowIso(),
      );
  }

  getAsideTurnOwner(asideSessionId: string): {
    asideSessionId: string;
    bindingId: string;
    messageId: string | null;
    suppressAutoRelay: boolean;
    baselineRevision: number | null;
    baselineAnswer: string | null;
    updatedAt: string;
  } | null {
    const row = this.db
      .prepare('SELECT * FROM aside_turn_owners WHERE aside_session_id = ?')
      .get(asideSessionId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      asideSessionId: String(row.aside_session_id),
      bindingId: String(row.binding_id),
      messageId: row.message_id ? String(row.message_id) : null,
      suppressAutoRelay: Number(row.suppress_auto_relay ?? 0) !== 0,
      baselineRevision:
        row.baseline_revision !== null && row.baseline_revision !== undefined
          ? Number(row.baseline_revision)
          : null,
      baselineAnswer:
        row.baseline_answer !== null && row.baseline_answer !== undefined
          ? String(row.baseline_answer)
          : null,
      updatedAt: String(row.updated_at),
    };
  }

  consumeAsideTurnOwner(asideSessionId: string): {
    asideSessionId: string;
    bindingId: string;
    messageId: string | null;
    suppressAutoRelay: boolean;
    baselineRevision: number | null;
    baselineAnswer: string | null;
    updatedAt: string;
  } | null {
    const owner = this.getAsideTurnOwner(asideSessionId);
    if (owner) {
      this.db
        .prepare('DELETE FROM aside_turn_owners WHERE aside_session_id = ?')
        .run(asideSessionId);
    }
    return owner;
  }

  clearAsideTurnOwnerIfMessage(asideSessionId: string, messageId: string): void {
    this.db
      .prepare(
        'DELETE FROM aside_turn_owners WHERE aside_session_id = ? AND message_id = ?',
      )
      .run(asideSessionId, messageId);
  }

  isAsideMessageAnswered(messageId: string): boolean {
    const row = this.db
      .prepare('SELECT 1 FROM aside_answered_messages WHERE message_id = ?')
      .get(messageId) as Record<string, unknown> | undefined;
    return Boolean(row);
  }

  markAsideMessageAnswered(
    messageId: string,
    asideSessionId: string,
    bindingId: string,
  ): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO aside_answered_messages (
          message_id, aside_session_id, binding_id, answered_at
        ) VALUES (?, ?, ?, ?)`,
      )
      .run(messageId, asideSessionId, bindingId, nowIso());
  }

  markAsideMessagesAnswered(
    messageIds: string[],
    asideSessionId: string,
    bindingId: string,
  ): void {
    const ts = nowIso();
    const stmt = this.db.prepare(
      `INSERT OR IGNORE INTO aside_answered_messages (
        message_id, aside_session_id, binding_id, answered_at
      ) VALUES (?, ?, ?, ?)`,
    );
    for (const id of messageIds) {
      if (id) stmt.run(id, asideSessionId, bindingId, ts);
    }
  }

  listHeldMessages(bindingId?: string): BridgeMessage[] {
    const rows = bindingId
      ? (this.db
          .prepare(
            `SELECT * FROM messages
             WHERE binding_id = ? AND delivery_state IS NULL AND delivery_status = 'queued'
               AND metadata_json LIKE '%"heldReason"%'
             ORDER BY created_at ASC, rowid ASC`,
          )
          .all(bindingId) as Record<string, unknown>[])
      : (this.db
          .prepare(
            `SELECT * FROM messages
             WHERE delivery_state IS NULL AND delivery_status = 'queued'
               AND metadata_json LIKE '%"heldReason"%'
             ORDER BY created_at ASC, rowid ASC`,
          )
          .all() as Record<string, unknown>[]);
    return rows.map((row) => this.mapMessage(row));
  }

  releaseHeldMessages(bindingId: string, nowMs = Date.now()): BridgeMessage[] {
    const held = this.listHeldMessages(bindingId);
    const released: BridgeMessage[] = [];
    for (const m of held) {
      const nextMeta = { ...m.metadata };
      delete nextMeta.heldReason;
      // G16: Clear forced `stopped` / stale `autoTurnsLeft` so Continue actually resumes back-and-forth
      delete nextMeta.stopped;
      delete nextMeta.autoTurnsLeft;
      this.updateMessageMetadata(m.id, nextMeta);
      this.db
        .prepare(
          `UPDATE messages SET
            delivery_state = 'queued',
            delivery_status = 'queued',
            attempts = 0,
            queued_at = ?,
            next_attempt_at = ?,
            delivery_detail = 'Released by operator (Continue).'
          WHERE id = ?`,
        )
        .run(nowMs, nowMs, m.id);
      const updated = this.getMessageById(m.id);
      if (updated) released.push(updated);
    }
    return released;
  }

  retryFailedDelivery(id: string, nowMs = Date.now()): BridgeMessage | null {
    const msg = this.getMessageById(id);
    if (!msg) return null;
    const nextMeta = { ...(msg.metadata ?? {}) };
    delete nextMeta.firstFailedAt;
    this.db
      .prepare(
        `UPDATE messages SET
          delivery_state = 'queued',
          delivery_status = 'queued',
          attempts = 0,
          queued_at = ?,
          next_attempt_at = ?,
          handed_off_rev = NULL,
          handed_off_at = NULL,
          delivery_detail = 'Queued for manual retry.',
          metadata_json = ?
        WHERE id = ?`,
      )
      .run(nowMs, nowMs, JSON.stringify(nextMeta), id);
    return this.getMessageById(id);
  }

  getDeliveryQueueStats(): {
    queued: number;
    handedOff: number;
    started: number;
    failed: number;
  } {
    const rows = this.db
      .prepare(
        `SELECT delivery_state AS st, COUNT(*) AS cnt
         FROM messages
         WHERE delivery_state IN ('queued', 'handed_off', 'started', 'failed')
         GROUP BY delivery_state`,
      )
      .all() as Array<{ st: string; cnt: number }>;
    const map = new Map(rows.map((r) => [r.st, Number(r.cnt)]));
    return {
      queued: map.get('queued') ?? 0,
      handedOff: map.get('handed_off') ?? 0,
      started: map.get('started') ?? 0,
      failed: map.get('failed') ?? 0,
    };
  }

  listMessages(opts: {
    bindingId?: string;
    recipient?: MessageRecipient;
    unreadOnly?: boolean;
    limit?: number;
  }): BridgeMessage[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (opts.bindingId) {
      clauses.push('binding_id = ?');
      params.push(opts.bindingId);
    }
    if (opts.recipient) {
      clauses.push('(recipient = ? OR recipient = ?)');
      params.push(opts.recipient, 'both');
    }
    if (opts.unreadOnly) {
      clauses.push('read_at IS NULL');
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT * FROM messages ${where} ORDER BY created_at DESC, rowid DESC LIMIT ?`,
      )
      .all(...params) as Record<string, unknown>[];
    return rows.map((row) => this.mapMessage(row)).reverse();
  }

  markMessagesRead(messageIds: string[]): number {
    if (messageIds.length === 0) return 0;
    const now = nowIso();
    const placeholders = messageIds.map(() => '?').join(', ');
    const result = this.db
      .prepare(
        `UPDATE messages
         SET read_at = COALESCE(read_at, ?),
             delivery_status = CASE WHEN delivery_status = 'queued' AND recipient != 'both' THEN 'delivered' ELSE delivery_status END,
             delivery_state = CASE WHEN delivery_state IN ('queued', 'handed_off') AND recipient != 'both' THEN 'delivered' ELSE delivery_state END,
             next_attempt_at = CASE WHEN delivery_state IN ('queued', 'handed_off') AND recipient != 'both' THEN NULL ELSE next_attempt_at END
         WHERE id IN (${placeholders})`,
      )
      .run(now, ...messageIds);
    return Number(result.changes);
  }

  scrubSensitiveMessageBodies(messageIds: string[]): void {
    if (messageIds.length === 0) return;
    const placeholders = messageIds.map(() => '?').join(', ');
    this.db
      .prepare(
        `UPDATE messages SET body = '[Sensitive verification payload delivered and scrubbed]' WHERE id IN (${placeholders})`,
      )
      .run(...messageIds);
  }

  listMessagesForSession(opts: {
    binding: SessionBinding;
    side: BindingSide;
    unreadOnly?: boolean;
    limit?: number;
  }): BridgeMessage[] {
    const limit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
    const all = this.listMessages({
      bindingId: opts.binding.id,
      limit: Math.min(limit * 4, 200),
    });
    return all
      .filter(
        (m) =>
          !this.isHeldMessage(m) &&
          messageTargetsSession(
            opts.binding,
            m,
            opts.side,
            opts.unreadOnly ?? false,
          ),
      )
      .slice(-limit);
  }

  markMessagesReadForSession(
    messages: BridgeMessage[],
    binding: SessionBinding,
    sessionId: string,
  ): number {
    if (messages.length === 0) return 0;
    const singleTargetIds: string[] = [];
    let updated = 0;

    for (const m of messages) {
      const sides = resolveMessageTargetSides(binding, m);
      if (sides.length <= 1 && m.recipient !== 'both') {
        singleTargetIds.push(m.id);
        continue;
      }
      // Multi-target (`both`) message: track per-session read receipts so the peer still receives it
      const existingReadBy = Array.isArray(m.metadata.readBySessions)
        ? (m.metadata.readBySessions as unknown[]).map(String)
        : [];
      if (!existingReadBy.includes(sessionId)) {
        existingReadBy.push(sessionId);
      }
      const nextMeta = { ...m.metadata, readBySessions: existingReadBy };
      this.updateMessageMetadata(m.id, nextMeta);
      const bothRead =
        existingReadBy.includes(binding.leftSessionId) &&
        existingReadBy.includes(binding.rightSessionId);
      if (bothRead) {
        this.db
          .prepare('UPDATE messages SET read_at = COALESCE(read_at, ?) WHERE id = ?')
          .run(nowIso(), m.id);
      }
      updated += 1;
    }

    if (singleTargetIds.length > 0) {
      updated += this.markMessagesRead(singleTargetIds);
    }
    return updated;
  }

  countUnreadForBinding(
    bindingId: string,
    recipient: 'antigravity' | 'aside',
    side?: BindingSide,
  ): number {
    if (side) {
      const binding = this.getBindingById(bindingId);
      if (!binding) return 0;
      return this.listMessagesForSession({
        binding,
        side,
        unreadOnly: true,
        limit: 200,
      }).length;
    }
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS count FROM messages
         WHERE binding_id = ? AND (recipient = ? OR recipient = 'both')
           AND read_at IS NULL
           AND NOT (delivery_state IS NULL AND metadata_json LIKE '%"heldReason"%')`,
      )
      .get(bindingId, recipient) as { count: number };
    return Number(row?.count ?? 0);
  }

  // ---------- Verification Handoffs ----------

  private mapHandoff(row: Record<string, unknown>): VerificationHandoff {
    return {
      id: String(row.id),
      bindingId: row.binding_id ? String(row.binding_id) : null,
      requester: row.requester as VerificationHandoff['requester'],
      requesterSessionId: String(row.requester_session_id),
      category: row.category as VerificationHandoff['category'],
      title: String(row.title),
      instructions: String(row.instructions),
      targetApp: String(row.target_app ?? ''),
      accountHint: row.account_hint ? String(row.account_hint) : null,
      challengeCode: row.challenge_code ? String(row.challenge_code) : null,
      deepLink: row.deep_link ? String(row.deep_link) : null,
      responseMode: (row.response_mode as VerificationHandoff['responseMode']) ?? 'note',
      redactResponse: Boolean(row.redact_response),
      status: row.status as HandoffStatus,
      responseNote: row.response_note ? String(row.response_note) : null,
      resolvedBy: row.resolved_by ? String(row.resolved_by) : null,
      autoResumeTarget: row.auto_resume_target as VerificationHandoff['autoResumeTarget'],
      createdAt: String(row.created_at),
      resolvedAt: row.resolved_at ? String(row.resolved_at) : null,
      expiresAt: row.expires_at ? String(row.expires_at) : null,
    };
  }

  createHandoff(input: CreateHandoffInput): VerificationHandoff {
    const id = `hnd_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
    const now = nowIso();
    const preset = getVerificationPreset(input.category);
    const expiresAt =
      input.expiresInMinutes && input.expiresInMinutes > 0
        ? new Date(Date.now() + input.expiresInMinutes * 60_000).toISOString()
        : new Date(Date.now() + 15 * 60_000).toISOString();

    this.db
      .prepare(
        `INSERT INTO handoffs (
          id, binding_id, requester, requester_session_id, category,
          title, instructions, target_app, account_hint, challenge_code, deep_link,
          response_mode, redact_response, status,
          auto_resume_target, created_at, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`,
      )
      .run(
        id,
        input.bindingId ?? null,
        input.requester,
        input.requesterSessionId,
        preset.category,
        input.title,
        input.instructions?.trim() || preset.defaultInstructions,
        input.targetApp?.trim() || preset.targetApp,
        input.accountHint?.trim() || null,
        input.challengeCode?.trim() || null,
        input.deepLink ?? preset.mobileLaunchUrl ?? null,
        input.responseMode ?? preset.responseMode,
        (input.redactResponse ?? preset.redactResponse) ? 1 : 0,
        input.autoResumeTarget ?? 'requester',
        now,
        expiresAt,
      );

    return this.getHandoffById(id)!;
  }

  getHandoffById(id: string): VerificationHandoff | null {
    const row = this.db
      .prepare('SELECT * FROM handoffs WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapHandoff(row) : null;
  }

  listHandoffs(opts?: {
    status?: HandoffStatus;
    bindingId?: string;
    requesterSessionId?: string;
    limit?: number;
  }): VerificationHandoff[] {
    // Auto-expire overdue pending handoffs
    this.db
      .prepare(
        `UPDATE handoffs SET status = 'expired' WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at < ?`,
      )
      .run(nowIso());

    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (opts?.status) {
      clauses.push('status = ?');
      params.push(opts.status);
    }
    if (opts?.bindingId) {
      clauses.push('binding_id = ?');
      params.push(opts.bindingId);
    }
    if (opts?.requesterSessionId) {
      clauses.push('requester_session_id = ?');
      params.push(opts.requesterSessionId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(opts?.limit ?? 50, 1), 200);
    params.push(limit);

    const rows = this.db
      .prepare(`SELECT * FROM handoffs ${where} ORDER BY created_at DESC, rowid DESC LIMIT ?`)
      .all(...params) as Record<string, unknown>[];
    return rows.map((row) => this.mapHandoff(row));
  }

  resolveHandoff(
    id: string,
    resolution: {
      status: 'approved' | 'completed' | 'rejected';
      responseNote?: string | null;
      resolvedBy?: string;
    },
  ): VerificationHandoff | null {
    const existing = this.getHandoffById(id);
    if (!existing) return null;
    const now = nowIso();
    this.db
      .prepare(
        `UPDATE handoffs SET status = ?, response_note = ?, resolved_by = ?, resolved_at = ? WHERE id = ?`,
      )
      .run(
        resolution.status,
        resolution.responseNote ?? null,
        resolution.resolvedBy ?? 'mobile',
        now,
        id,
      );
    return this.getHandoffById(id);
  }

  // ---------- Audit Events ----------

  recordAudit(event: {
    eventType: string;
    actor: string;
    sessionId?: string | null;
    bindingId?: string | null;
    allowed: boolean;
    reason: string;
    details?: Record<string, unknown>;
  }): AuditEvent {
    const id = `aud_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
    const now = nowIso();
    this.db
      .prepare(
        `INSERT INTO audit_events (
          id, event_type, actor, session_id, binding_id, allowed, reason, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        event.eventType,
        event.actor,
        event.sessionId ?? null,
        event.bindingId ?? null,
        event.allowed ? 1 : 0,
        event.reason,
        JSON.stringify(event.details ?? {}),
        now,
      );

    return {
      id,
      eventType: event.eventType,
      actor: event.actor,
      sessionId: event.sessionId ?? null,
      bindingId: event.bindingId ?? null,
      allowed: event.allowed,
      reason: event.reason,
      details: event.details ?? {},
      createdAt: now,
    };
  }

  listAuditEvents(limit = 80): AuditEvent[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_events ORDER BY created_at DESC, rowid DESC LIMIT ?')
      .all(Math.min(Math.max(limit, 1), 300)) as Record<string, unknown>[];
    return rows.map((row) => ({
      id: String(row.id),
      eventType: String(row.event_type),
      actor: String(row.actor),
      sessionId: row.session_id ? String(row.session_id) : null,
      bindingId: row.binding_id ? String(row.binding_id) : null,
      allowed: Boolean(row.allowed),
      reason: String(row.reason),
      details: safeJsonParse<Record<string, unknown>>(
        row.details_json as string,
        {},
      ),
      createdAt: String(row.created_at),
    }));
  }

  // ---------- Mobile Device Pairing & Auth ----------

  createMobilePairCode(label = 'Mobile Companion', ttlMinutes = 10): {
    code: string;
    expiresAt: string;
  } {
    // L2: 10-char Crockford Base32 (~50 bits of entropy, easy to type on mobile)
    const alphabet = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';
    const bytes = crypto.randomBytes(10);
    let code = '';
    for (let i = 0; i < 10; i++) {
      code += alphabet[bytes[i] % alphabet.length];
    }
    const expiresAt = new Date(Date.now() + ttlMinutes * 60_000).toISOString();
    this.db
      .prepare(
        'INSERT INTO mobile_pair_codes (code, label, expires_at) VALUES (?, ?, ?)',
      )
      .run(code, label, expiresAt);
    return { code, expiresAt };
  }

  redeemMobilePairCode(
    code: string,
    deviceLabel?: string,
  ): { device: MobileDevice; token: string } | null {
    const normalized = code.trim().toUpperCase();
    const row = this.db
      .prepare(
        'SELECT * FROM mobile_pair_codes WHERE code = ? AND consumed_at IS NULL AND expires_at > ?',
      )
      .get(normalized, nowIso()) as Record<string, unknown> | undefined;
    if (!row) return null;

    const now = nowIso();
    this.db
      .prepare('UPDATE mobile_pair_codes SET consumed_at = ? WHERE code = ?')
      .run(now, normalized);

    const id = `mob_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const token = `agb_mob_${crypto.randomBytes(24).toString('hex')}`;
    const label = deviceLabel?.trim() || String(row.label || 'Mobile Device');

    this.db
      .prepare(
        `INSERT INTO mobile_devices (id, label, token_hash, token_prefix, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, label, hashToken(token), token.slice(0, 14), now, now);

    return {
      token,
      device: {
        id,
        label,
        tokenPrefix: token.slice(0, 14),
        createdAt: now,
        lastUsedAt: now,
        revokedAt: null,
      },
    };
  }

  verifyMobileToken(token: string): MobileDevice | null {
    const row = this.db
      .prepare(
        'SELECT * FROM mobile_devices WHERE token_hash = ? AND revoked_at IS NULL',
      )
      .get(hashToken(token)) as Record<string, unknown> | undefined;
    if (!row) return null;

    const now = nowIso();
    this.db
      .prepare('UPDATE mobile_devices SET last_used_at = ? WHERE id = ?')
      .run(now, String(row.id));

    return {
      id: String(row.id),
      label: String(row.label),
      tokenPrefix: String(row.token_prefix),
      createdAt: String(row.created_at),
      lastUsedAt: now,
      revokedAt: null,
    };
  }

  listMobileDevices(): MobileDevice[] {
    const rows = this.db
      .prepare('SELECT * FROM mobile_devices ORDER BY created_at DESC, rowid DESC')
      .all() as Record<string, unknown>[];
    return rows.map((row) => ({
      id: String(row.id),
      label: String(row.label),
      tokenPrefix: String(row.token_prefix),
      createdAt: String(row.created_at),
      lastUsedAt: row.last_used_at ? String(row.last_used_at) : null,
      revokedAt: row.revoked_at ? String(row.revoked_at) : null,
    }));
  }

  revokeMobileDevice(id: string): boolean {
    const result = this.db
      .prepare(
        'UPDATE mobile_devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
      )
      .run(nowIso(), id);
    return Number(result.changes) > 0;
  }

  // ---------- Observed Antigravity Sessions (Hook Registry & Title Cache) ----------

  upsertObservedAntigravitySession(session: {
    conversationId: string;
    title?: string;
    summary?: string;
    runState?: string;
    projectId?: string | null;
    updateTime?: string | null;
  }): void {
    const cleanTitle = sanitizeSessionTitle(session.title);
    const cleanSummary = String(session.summary ?? '').trim();
    const ts = session.updateTime?.trim() || nowIso();
    this.db
      .prepare(
        `INSERT INTO observed_agy_sessions (conversation_id, title, summary, run_state, project_id, update_time)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(conversation_id) DO UPDATE SET
           title = CASE WHEN excluded.title != '' THEN excluded.title ELSE observed_agy_sessions.title END,
           summary = CASE WHEN excluded.summary != '' THEN excluded.summary ELSE observed_agy_sessions.summary END,
           run_state = excluded.run_state,
           project_id = COALESCE(excluded.project_id, observed_agy_sessions.project_id),
           update_time = excluded.update_time`,
      )
      .run(
        session.conversationId,
        cleanTitle,
        cleanSummary,
        session.runState ?? 'RUN_STATE_IDLE',
        session.projectId ?? null,
        ts,
      );

    // Backfill real titles onto any bindings whose matching Antigravity endpoint title is empty or a placeholder
    if (cleanTitle) {
      const now = nowIso();
      this.db
        .prepare(
          `UPDATE bindings
           SET antigravity_title = ?, updated_at = ?
           WHERE left_app = 'antigravity'
             AND antigravity_conversation_id = ?
             AND (antigravity_title = '' OR LOWER(antigravity_title) = 'untitled')`,
        )
        .run(cleanTitle, now, session.conversationId);
      this.db
        .prepare(
          `UPDATE bindings
           SET aside_title = ?, updated_at = ?
           WHERE right_app = 'antigravity'
             AND aside_session_id = ?
             AND (aside_title = '' OR LOWER(aside_title) = 'untitled')`,
        )
        .run(cleanTitle, now, session.conversationId);
    }
  }

  /**
   * Persists authoritative top-level conversations from ConversationService into SQLite
   * and prunes anonymous untitled subagent rows that aren't bound.
   */
  syncAntigravityConversations(conversations: LiveAntigravityConversation[]): void {
    const liveIds = new Set<string>();
    for (const c of conversations) {
      liveIds.add(c.id);
      this.upsertObservedAntigravitySession({
        conversationId: c.id,
        title: c.title,
        summary: c.summary,
        runState: c.runState,
        projectId: c.projectId,
        updateTime: c.updateTime,
      });
    }

    // Prune stale untitled rows (typically ephemeral subagent child conversations)
    // that are not in the authoritative top-level list and have no binding.
    const rows = this.db
      .prepare('SELECT conversation_id, title, summary FROM observed_agy_sessions')
      .all() as Array<{ conversation_id: string; title: string; summary: string }>;
    const boundIds = new Set<string>();
    for (const b of this.listBindings()) {
      for (const ep of getEndpointsForApp(b, 'antigravity')) {
        boundIds.add(ep.sessionId);
      }
    }
    const delStmt = this.db.prepare(
      'DELETE FROM observed_agy_sessions WHERE conversation_id = ?',
    );
    for (const row of rows) {
      const hasTitle = Boolean(sanitizeSessionTitle(row.title) || row.summary.trim());
      if (!liveIds.has(row.conversation_id) && !boundIds.has(row.conversation_id) && !hasTitle) {
        delStmt.run(row.conversation_id);
      }
    }
  }

  listObservedAntigravitySessions(limit = 40): LiveAntigravityConversation[] {
    const rows = this.db
      .prepare(
        'SELECT * FROM observed_agy_sessions ORDER BY update_time DESC LIMIT ?',
      )
      .all(limit) as Record<string, unknown>[];

    const aliases = this.listSessionAliases('antigravity');

    // Map known non-placeholder titles from existing bindings as fallback
    const bindingTitles = new Map<string, string>();
    for (const b of this.listBindings()) {
      for (const ep of getEndpointsForApp(b, 'antigravity')) {
        const clean = sanitizeSessionTitle(ep.title);
        if (clean && !bindingTitles.has(ep.sessionId)) {
          bindingTitles.set(ep.sessionId, clean);
        }
      }
    }

    const nowMs = Date.now();
    const STALE_RUNNING_MS = 3 * 60_000;

    return rows.map((row) => {
      const id = String(row.conversation_id);
      const updateTime = String(row.update_time);
      const updatedMs = Date.parse(updateTime);
      let runState = String(row.run_state || 'RUN_STATE_IDLE');
      if (
        runState === 'RUN_STATE_RUNNING' &&
        (!Number.isFinite(updatedMs) || nowMs - updatedMs > STALE_RUNNING_MS)
      ) {
        runState = 'RUN_STATE_IDLE';
      }

      const title =
        aliases.get(id) ||
        sanitizeSessionTitle(String(row.title || '')) ||
        bindingTitles.get(id) ||
        '';
      return {
        id,
        title,
        summary: String(row.summary || ''),
        runState,
        projectId: row.project_id ? String(row.project_id) : null,
        updateTime,
        source: 'hook_registry',
      };
    });
  }

  // ---------- Custom Session Display Aliases (User Renames) ----------

  setSessionAlias(
    app: 'antigravity' | 'aside',
    sessionId: string,
    rawTitle: string,
  ): {
    app: 'antigravity' | 'aside';
    sessionId: string;
    title: string;
    updatedBindings: SessionBinding[];
  } {
    const cleanId = String(sessionId ?? '').trim();
    if (!cleanId) {
      throw new Error('Session ID is required.');
    }
    const cleanTitle = String(rawTitle ?? '')
      .replace(/[\x00-\x1f\x7f]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 80);
    if (!cleanTitle) {
      throw new Error('Session name cannot be empty.');
    }

    const now = nowIso();
    this.db
      .prepare(
        `INSERT INTO session_aliases (app, session_id, title, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(app, session_id) DO UPDATE SET
           title = excluded.title,
           updated_at = excluded.updated_at`,
      )
      .run(app, cleanId, cleanTitle, now);

    if (app === 'antigravity') {
      this.db
        .prepare(
          `INSERT INTO observed_agy_sessions (conversation_id, title, summary, run_state, project_id, update_time)
           VALUES (?, ?, '', 'RUN_STATE_IDLE', NULL, ?)
           ON CONFLICT(conversation_id) DO UPDATE SET
             title = excluded.title`,
        )
        .run(cleanId, cleanTitle, now);
    }

    this.db
      .prepare(
        `UPDATE bindings
         SET antigravity_title = ?, updated_at = ?
         WHERE left_app = ? AND antigravity_conversation_id = ?`,
      )
      .run(cleanTitle, now, app, cleanId);
    this.db
      .prepare(
        `UPDATE bindings
         SET aside_title = ?, updated_at = ?
         WHERE right_app = ? AND aside_session_id = ?`,
      )
      .run(cleanTitle, now, app, cleanId);

    return {
      app,
      sessionId: cleanId,
      title: cleanTitle,
      updatedBindings:
        app === 'antigravity'
          ? this.listBindings({ antigravityConversationId: cleanId })
          : this.listBindings({ asideSessionId: cleanId }),
    };
  }

  getSessionAlias(
    app: 'antigravity' | 'aside',
    sessionId: string,
  ): string | null {
    const row = this.db
      .prepare(
        'SELECT title FROM session_aliases WHERE app = ? AND session_id = ?',
      )
      .get(app, sessionId) as { title?: string } | undefined;
    return row?.title ? String(row.title) : null;
  }

  listSessionAliases(app: 'antigravity' | 'aside'): Map<string, string> {
    const rows = this.db
      .prepare('SELECT session_id, title FROM session_aliases WHERE app = ?')
      .all(app) as Array<{ session_id: string; title: string }>;
    const map = new Map<string, string>();
    for (const r of rows) {
      if (r.title) map.set(String(r.session_id), String(r.title));
    }
    return map;
  }

  // ---------- Binding Thread Digests ----------

  getBindingDigestOverride(bindingId: string): {
    goal?: string;
    decisions?: Array<{ text: string; who: string; when: string }>;
    openQuestions?: Array<{ text: string; who: string; when: string }>;
    blockers?: Array<{ text: string; who: string; when: string }>;
    nextActions?: { antigravity: string[]; aside: string[]; operator: string[] };
    pinned: boolean;
    updatedAt: string;
  } | null {
    const row = this.db
      .prepare('SELECT * FROM binding_digests WHERE binding_id = ?')
      .get(bindingId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      goal: String(row.goal ?? ''),
      decisions: safeJsonParse(String(row.decisions_json ?? '[]'), []),
      openQuestions: safeJsonParse(String(row.open_questions_json ?? '[]'), []),
      blockers: safeJsonParse(String(row.blockers_json ?? '[]'), []),
      nextActions: safeJsonParse(String(row.next_actions_json ?? '{}'), {
        antigravity: [],
        aside: [],
        operator: [],
      }),
      pinned: Boolean(row.pinned),
      updatedAt: String(row.updated_at ?? ''),
    };
  }

  saveBindingDigestOverride(
    bindingId: string,
    input: {
      goal?: string;
      decisions?: Array<{ text: string; who: string; when: string }>;
      openQuestions?: Array<{ text: string; who: string; when: string }>;
      blockers?: Array<{ text: string; who: string; when: string }>;
      nextActions?: { antigravity: string[]; aside: string[]; operator: string[] };
      pinned?: boolean;
    },
  ): void {
    const ts = nowIso();
    this.db
      .prepare(
        `INSERT INTO binding_digests (
           binding_id, goal, decisions_json, open_questions_json, blockers_json, next_actions_json, pinned, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(binding_id) DO UPDATE SET
           goal = excluded.goal,
           decisions_json = excluded.decisions_json,
           open_questions_json = excluded.open_questions_json,
           blockers_json = excluded.blockers_json,
           next_actions_json = excluded.next_actions_json,
           pinned = excluded.pinned,
           updated_at = excluded.updated_at`,
      )
      .run(
        bindingId,
        String(input.goal ?? ''),
        JSON.stringify(input.decisions ?? []),
        JSON.stringify(input.openQuestions ?? []),
        JSON.stringify(input.blockers ?? []),
        JSON.stringify(
          input.nextActions ?? { antigravity: [], aside: [], operator: [] },
        ),
        input.pinned === false ? 0 : 1,
        ts,
      );
  }

  clearBindingDigestOverride(bindingId: string): void {
    this.db
      .prepare('DELETE FROM binding_digests WHERE binding_id = ?')
      .run(bindingId);
  }
}
