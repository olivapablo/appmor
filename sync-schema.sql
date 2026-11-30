-- ============================================================
-- Appmor Cloud Sync — Schema D1 (Etapa 5 - Bloque B)
-- Base de datos: appmor-sync-db
-- ============================================================
-- Instrucciones de deploy:
--   wrangler d1 create appmor-sync-db
--   wrangler d1 execute appmor-sync-db --file=sync-schema.sql
-- ============================================================

PRAGMA foreign_keys = ON;

-- ── Cuenta propietaria única (Google Sign-In, singleton) ─────────────────────
CREATE TABLE IF NOT EXISTS accounts (
  id              TEXT PRIMARY KEY,
  google_sub      TEXT NOT NULL UNIQUE,    -- identificador inmutable de Google
  email           TEXT NOT NULL DEFAULT '',
  name            TEXT NOT NULL DEFAULT '',
  singleton_lock  INTEGER NOT NULL DEFAULT 1 CHECK (singleton_lock = 1),
  created_at      TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_singleton
  ON accounts (singleton_lock);             -- garantiza una sola fila

-- ── Nonces de un solo uso (anti-replay para Google ID tokens) ────────────────
CREATE TABLE IF NOT EXISTS auth_nonces (
  nonce       TEXT PRIMARY KEY,
  expires_at  TEXT NOT NULL,
  used_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_auth_nonces_expires ON auth_nonces (expires_at);

-- ── Sesiones por dispositivo ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sessions (
  id                  TEXT PRIMARY KEY,
  account_id          TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  refresh_token_hash  TEXT NOT NULL UNIQUE, -- SHA-256(refresh_token_raw) hex
  token_family_id     TEXT NOT NULL,        -- para revocar familia ante reuso
  generation          INTEGER NOT NULL DEFAULT 1,
  device_label        TEXT NOT NULL DEFAULT 'Dispositivo',
  last_pulled_seq     INTEGER NOT NULL DEFAULT 0,
  expires_at          TEXT NOT NULL,
  created_at          TEXT NOT NULL,
  last_used_at        TEXT,
  revoked_at          TEXT                  -- NULL = activa
);

CREATE INDEX IF NOT EXISTS idx_sessions_account   ON sessions (account_id);
CREATE INDEX IF NOT EXISTS idx_sessions_family    ON sessions (token_family_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires   ON sessions (expires_at);

-- ── Empleados (plantilla global con revisiones por campo) ────────────────────
CREATE TABLE IF NOT EXISTS employees (
  id          TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  nombre      TEXT NOT NULL,
  rol         TEXT NOT NULL DEFAULT '',
  color       TEXT NOT NULL DEFAULT '',
  nombre_rev  INTEGER NOT NULL DEFAULT 1,
  rol_rev     INTEGER NOT NULL DEFAULT 1,
  color_rev   INTEGER NOT NULL DEFAULT 1,
  deleted     INTEGER NOT NULL DEFAULT 0,
  server_seq  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_employees_account  ON employees (account_id);
CREATE INDEX IF NOT EXISTS idx_employees_seq      ON employees (account_id, server_seq);

-- ── Turnos (con revisiones por campo) ────────────────────────────────────────
CREATE TABLE IF NOT EXISTS shifts (
  id          TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  fecha       TEXT NOT NULL,
  obs         TEXT NOT NULL DEFAULT '',
  fecha_rev   INTEGER NOT NULL DEFAULT 1,
  obs_rev     INTEGER NOT NULL DEFAULT 1,
  is_active   INTEGER NOT NULL DEFAULT 1,
  server_seq  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  closed_at   TEXT                           -- NULL = turno activo
);

-- Solo puede existir un turno activo a la vez (constraint físico en D1)
CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_shift
  ON shifts (account_id) WHERE is_active = 1;

CREATE INDEX IF NOT EXISTS idx_shifts_account ON shifts (account_id);
CREATE INDEX IF NOT EXISTS idx_shifts_seq     ON shifts (account_id, server_seq);

-- ── Empleados en turno (con server_seq y revisiones de evaluación) ───────────
CREATE TABLE IF NOT EXISTS shift_employees (
  id                   TEXT PRIMARY KEY,
  shift_id             TEXT NOT NULL REFERENCES shifts(id) ON DELETE CASCADE,
  employee_id          TEXT,                 -- puede ser NULL si empleado fue eliminado
  nombre               TEXT NOT NULL,
  rol                  TEXT NOT NULL DEFAULT '',
  color_idx            INTEGER NOT NULL DEFAULT 0,
  eval_score           TEXT,                 -- 'positivo'|'regular'|'negativo' o NULL
  eval_comentario      TEXT NOT NULL DEFAULT '',
  eval_score_rev       INTEGER NOT NULL DEFAULT 0,
  eval_comentario_rev  INTEGER NOT NULL DEFAULT 0,
  deleted              INTEGER NOT NULL DEFAULT 0,
  server_seq           INTEGER NOT NULL DEFAULT 0,
  updated_at           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shift_employees_shift ON shift_employees (shift_id);
CREATE INDEX IF NOT EXISTS idx_shift_employees_seq   ON shift_employees (shift_id, server_seq);

-- ── Eventos de turno ─────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS shift_events (
  id                TEXT PRIMARY KEY,
  shift_id          TEXT NOT NULL REFERENCES shifts(id) ON DELETE CASCADE,
  shift_employee_id TEXT REFERENCES shift_employees(id) ON DELETE SET NULL,
  tipo              TEXT NOT NULL,           -- 'tarea'|'destacado'|'observacion'|...
  desc              TEXT NOT NULL DEFAULT '',
  hora              TEXT NOT NULL,
  deleted           INTEGER NOT NULL DEFAULT 0,
  server_seq        INTEGER NOT NULL DEFAULT 0,
  created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shift_events_shift ON shift_events (shift_id);
CREATE INDEX IF NOT EXISTS idx_shift_events_seq   ON shift_events (shift_id, server_seq);

-- ── Incidencias ──────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incidents (
  id          TEXT PRIMARY KEY,
  shift_id    TEXT NOT NULL REFERENCES shifts(id) ON DELETE CASCADE,
  titulo      TEXT NOT NULL,
  desc        TEXT NOT NULL DEFAULT '',
  emp_id      TEXT,                          -- employee_id o shift_employee_id, puede ser NULL
  hora        TEXT NOT NULL,
  deleted     INTEGER NOT NULL DEFAULT 0,
  server_seq  INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_shift ON incidents (shift_id);
CREATE INDEX IF NOT EXISTS idx_incidents_seq   ON incidents (shift_id, server_seq);

-- ── Historial de informes ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS historial (
  id                TEXT PRIMARY KEY,
  account_id        TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  fecha             TEXT NOT NULL,
  texto             TEXT NOT NULL DEFAULT '',
  empleados_json    TEXT NOT NULL DEFAULT '[]',
  incidencias_json  TEXT NOT NULL DEFAULT '[]',
  ts                INTEGER,                 -- timestamp unix original
  deleted           INTEGER NOT NULL DEFAULT 0,
  server_seq        INTEGER NOT NULL DEFAULT 0,
  created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_historial_account ON historial (account_id);
CREATE INDEX IF NOT EXISTS idx_historial_seq     ON historial (account_id, server_seq);

-- ── Configuración (con revisiones por campo y server_seq) ────────────────────
CREATE TABLE IF NOT EXISTS config (
  account_id     TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  local_name     TEXT NOT NULL DEFAULT '',
  encargada      TEXT NOT NULL DEFAULT '',
  local_rev      INTEGER NOT NULL DEFAULT 1,
  encargada_rev  INTEGER NOT NULL DEFAULT 1,
  server_seq     INTEGER NOT NULL DEFAULT 0,
  updated_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_config_seq ON config (account_id, server_seq);

-- ── Tombstones (registros eliminados, 90 días de retención) ──────────────────
CREATE TABLE IF NOT EXISTS tombstones (
  id           TEXT PRIMARY KEY,
  account_id   TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  entity_type  TEXT NOT NULL,               -- 'employees'|'shift_employees'|'shift_events'|'incidents'|'historial'
  entity_id    TEXT NOT NULL,
  server_seq   INTEGER NOT NULL DEFAULT 0,
  deleted_at   TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tombstones_entity
  ON tombstones (entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_tombstones_seq
  ON tombstones (account_id, server_seq);
CREATE INDEX IF NOT EXISTS idx_tombstones_deleted_at
  ON tombstones (deleted_at);

-- ── Cursor de secuencia del servidor ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sync_sequence (
  account_id  TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  server_seq  INTEGER NOT NULL DEFAULT 0
);

-- ── Operaciones procesadas (idempotencia) ────────────────────────────────────
CREATE TABLE IF NOT EXISTS processed_ops (
  op_id         TEXT PRIMARY KEY,
  account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  result_json   TEXT NOT NULL DEFAULT '{}',
  processed_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_processed_ops_account      ON processed_ops (account_id);
CREATE INDEX IF NOT EXISTS idx_processed_ops_processed_at ON processed_ops (processed_at);

-- ── Eventos de seguridad ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS security_events (
  id          TEXT PRIMARY KEY,
  account_id  TEXT REFERENCES accounts(id) ON DELETE SET NULL,
  event_type  TEXT NOT NULL,               -- 'REFRESH_TOKEN_REUSE'|'LOGIN_FAILED'|...
  detail      TEXT NOT NULL DEFAULT '{}', -- JSON
  created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_account ON security_events (account_id);

-- ── Backups (snapshots de turnos cerrados y pre-restauración) ────────────────
CREATE TABLE IF NOT EXISTS backups (
  id             TEXT PRIMARY KEY,
  account_id     TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  label          TEXT NOT NULL DEFAULT '',
  snapshot_json  TEXT NOT NULL DEFAULT '{}',
  size_bytes     INTEGER NOT NULL DEFAULT 0,
  created_at     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_backups_account ON backups (account_id, created_at);
