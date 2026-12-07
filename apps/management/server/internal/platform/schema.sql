CREATE TABLE IF NOT EXISTS platform_users (
 id text PRIMARY KEY, username text NOT NULL UNIQUE, password_hash bytea NOT NULL,
 role text NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS platform_sessions (
 token_hash text PRIMARY KEY, user_id text NOT NULL REFERENCES platform_users(id),
 expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_devices (
 id text PRIMARY KEY, owner_id text NOT NULL REFERENCES platform_users(id), name text NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','disabled')),
 generation bigint NOT NULL DEFAULT 1, enrollment_hash text UNIQUE,
 public_key bytea, ek_fingerprint text, last_seen timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),
 CHECK(status != 'active' OR (public_key IS NOT NULL AND ek_fingerprint IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS platform_device_owner ON platform_devices(owner_id);
CREATE TABLE IF NOT EXISTS platform_challenges (
 id text PRIMARY KEY, device_id text NOT NULL REFERENCES platform_devices(id),
 kind text NOT NULL CHECK(kind IN ('enroll','login')), generation bigint NOT NULL,
 enrollment_hash text, secret_hash text, public_key bytea, ek_fingerprint text,
 nonce text, peer_key text, expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS platform_challenge_expiry ON platform_challenges(expires_at);
CREATE TABLE IF NOT EXISTS platform_audit (
 id bigserial PRIMARY KEY, owner_id text NOT NULL, actor_id text NOT NULL,
 device_id text, action text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS platform_audit_owner ON platform_audit(owner_id,id DESC);
CREATE TABLE IF NOT EXISTS platform_rebind_requests (
 id text PRIMARY KEY, device_id text NOT NULL REFERENCES platform_devices(id),
 owner_id text NOT NULL REFERENCES platform_users(id), reason text NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 created_at timestamptz NOT NULL DEFAULT now(), resolved_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS platform_one_pending_rebind ON platform_rebind_requests(device_id) WHERE status='pending';

-- Numeric transport IDs preserve the native client's nine-digit buffer contract.
CREATE SEQUENCE IF NOT EXISTS platform_signal_ids MINVALUE 100000000 MAXVALUE 999999999 START 100000000 NO CYCLE;
ALTER TABLE platform_devices ADD COLUMN IF NOT EXISTS signal_id bigint NOT NULL DEFAULT nextval('platform_signal_ids');
CREATE UNIQUE INDEX IF NOT EXISTS platform_device_signal_id ON platform_devices(signal_id);
CREATE TABLE IF NOT EXISTS platform_consumed_permits (
 jti text PRIMARY KEY, expires_at timestamptz NOT NULL
);
