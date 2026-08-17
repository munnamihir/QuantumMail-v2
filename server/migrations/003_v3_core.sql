BEGIN;

CREATE TABLE IF NOT EXISTS qm_org_store (
  org_id TEXT PRIMARY KEY,
  data JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE qm_devices
  ADD COLUMN IF NOT EXISTS org_id TEXT,
  ADD COLUMN IF NOT EXISTS enc_pub_jwk JSONB,
  ADD COLUMN IF NOT EXISTS sign_pub_jwk JSONB,
  ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS approved_by_device_id TEXT;

UPDATE qm_devices SET enc_pub_jwk=pub_jwk WHERE enc_pub_jwk IS NULL AND pub_jwk->>'kty'='RSA';
UPDATE qm_devices SET sign_pub_jwk=pub_jwk WHERE sign_pub_jwk IS NULL AND pub_jwk->>'kty'='OKP';
CREATE INDEX IF NOT EXISTS idx_qm_devices_org_user ON qm_devices(org_id,user_id);

CREATE TABLE IF NOT EXISTS qm_messages_v3 (
  message_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  sender_user_id TEXT NOT NULL,
  sender_username TEXT NOT NULL,
  protocol_version INT NOT NULL DEFAULT 3,
  crypto_suite TEXT NOT NULL DEFAULT 'AES-256-GCM+RSA-OAEP-SHA256',
  iv TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  aad TEXT NOT NULL DEFAULT 'quantummail:v3',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS qm_message_recipients_v3 (
  message_id TEXT NOT NULL REFERENCES qm_messages_v3(message_id) ON DELETE CASCADE,
  org_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  recipient_kind TEXT NOT NULL DEFAULT 'to',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(message_id,user_id)
);
CREATE INDEX IF NOT EXISTS idx_qm_msg_rcpt_v3_user ON qm_message_recipients_v3(org_id,user_id,created_at DESC);

CREATE TABLE IF NOT EXISTS qm_message_key_wraps_v3 (
  message_id TEXT NOT NULL REFERENCES qm_messages_v3(message_id) ON DELETE CASCADE,
  org_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  wrapped_dek TEXT NOT NULL,
  key_algorithm TEXT NOT NULL DEFAULT 'RSA-OAEP-SHA256',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY(message_id,device_id)
);
CREATE INDEX IF NOT EXISTS idx_qm_msg_wraps_v3_user_device ON qm_message_key_wraps_v3(org_id,user_id,device_id);

CREATE TABLE IF NOT EXISTS qm_attachments_v3 (
  attachment_id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES qm_messages_v3(message_id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  byte_size BIGINT NOT NULL DEFAULT 0,
  iv TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_qm_attachments_v3_message ON qm_attachments_v3(message_id);

CREATE TABLE IF NOT EXISTS qm_audit_events_v3 (
  event_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  actor_user_id TEXT,
  actor_device_id TEXT,
  action TEXT NOT NULL,
  resource_type TEXT,
  resource_id TEXT,
  outcome TEXT NOT NULL DEFAULT 'success',
  reason TEXT,
  ip_hash TEXT,
  user_agent TEXT,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_qm_audit_v3_org_created ON qm_audit_events_v3(org_id,created_at DESC);

ALTER TABLE qm_recovery_requests
  ADD COLUMN IF NOT EXISTS threshold_required INT NOT NULL DEFAULT 2,
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;


create table if not exists qm_device_trust_challenges_v3 (
  challenge_id text primary key,
  org_id text not null,
  user_id text not null,
  approver_device_id text not null,
  target_device_id text not null,
  nonce_b64 text not null,
  expires_at timestamptz not null,
  used_at timestamptz null,
  created_at timestamptz not null default now()
);
create index if not exists idx_qm_device_trust_challenges_active
  on qm_device_trust_challenges_v3(org_id,user_id,approver_device_id,target_device_id,expires_at);

create table if not exists qm_device_key_proof_challenges_v3 (
  challenge_id text primary key,
  org_id text not null,
  user_id text not null,
  device_id text not null,
  nonce_hash text not null,
  expires_at timestamptz not null,
  used_at timestamptz null,
  created_at timestamptz not null default now()
);
create index if not exists idx_qm_device_key_proof_active
  on qm_device_key_proof_challenges_v3(org_id,user_id,device_id,expires_at);

COMMIT;
