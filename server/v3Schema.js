import { pool } from "./db.js";

export async function ensureV3Tables() {
  await pool.query(`
    alter table qm_devices
      add column if not exists org_id text,
      add column if not exists enc_pub_jwk jsonb,
      add column if not exists sign_pub_jwk jsonb,
      add column if not exists approved_at timestamptz,
      add column if not exists approved_by_device_id text;
  `);

  await pool.query(`
    update qm_devices
       set enc_pub_jwk = pub_jwk
     where enc_pub_jwk is null
       and pub_jwk->>'kty' = 'RSA';
  `);

  await pool.query(`
    update qm_devices
       set sign_pub_jwk = pub_jwk
     where sign_pub_jwk is null
       and pub_jwk->>'kty' = 'OKP';
  `);

  await pool.query(`
    create index if not exists idx_qm_devices_org_user
      on qm_devices(org_id, user_id);
  `);

  await pool.query(`
    create table if not exists qm_messages_v3 (
      message_id text primary key,
      org_id text not null,
      sender_user_id text not null,
      sender_username text not null,
      protocol_version int not null default 3,
      crypto_suite text not null default 'AES-256-GCM+RSA-OAEP-SHA256',
      iv text not null,
      ciphertext text not null,
      aad text not null default 'quantummail:v3',
      created_at timestamptz not null default now(),
      expires_at timestamptz null,
      revoked_at timestamptz null
    );
  `);

  await pool.query(`
    create table if not exists qm_message_recipients_v3 (
      message_id text not null references qm_messages_v3(message_id) on delete cascade,
      org_id text not null,
      user_id text not null,
      recipient_kind text not null default 'to',
      created_at timestamptz not null default now(),
      primary key (message_id, user_id)
    );
  `);

  await pool.query(`
    create index if not exists idx_qm_msg_rcpt_v3_user
      on qm_message_recipients_v3(org_id, user_id, created_at desc);
  `);

  await pool.query(`
    create table if not exists qm_message_key_wraps_v3 (
      message_id text not null references qm_messages_v3(message_id) on delete cascade,
      org_id text not null,
      user_id text not null,
      device_id text not null,
      wrapped_dek text not null,
      key_algorithm text not null default 'RSA-OAEP-SHA256',
      created_at timestamptz not null default now(),
      primary key (message_id, device_id)
    );
  `);

  await pool.query(`
    create index if not exists idx_qm_msg_wraps_v3_user_device
      on qm_message_key_wraps_v3(org_id, user_id, device_id);
  `);

  await pool.query(`
    create table if not exists qm_attachments_v3 (
      attachment_id text primary key,
      message_id text not null references qm_messages_v3(message_id) on delete cascade,
      name text not null,
      mime_type text not null default 'application/octet-stream',
      byte_size bigint not null default 0,
      iv text not null,
      ciphertext text not null,
      created_at timestamptz not null default now()
    );
  `);

  await pool.query(`
    create index if not exists idx_qm_attachments_v3_message
      on qm_attachments_v3(message_id);
  `);

  await pool.query(`
    create table if not exists qm_audit_events_v3 (
      event_id text primary key,
      org_id text not null,
      actor_user_id text,
      actor_device_id text,
      action text not null,
      resource_type text,
      resource_id text,
      outcome text not null default 'success',
      reason text,
      ip_hash text,
      user_agent text,
      details jsonb not null default '{}'::jsonb,
      created_at timestamptz not null default now()
    );
  `);

  await pool.query(`
    create index if not exists idx_qm_audit_v3_org_created
      on qm_audit_events_v3(org_id, created_at desc);
  `);


  await pool.query(`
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
  `);

  await pool.query(`
    create index if not exists idx_qm_device_key_proof_active
      on qm_device_key_proof_challenges_v3(org_id,user_id,device_id,expires_at);
  `);

  await pool.query(`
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
  `);

  await pool.query(`
    create index if not exists idx_qm_device_trust_challenges_active
      on qm_device_trust_challenges_v3(org_id,user_id,approver_device_id,target_device_id,expires_at);
  `);

  await pool.query(`
    alter table qm_recovery_requests
      add column if not exists threshold_required int not null default 2,
      add column if not exists expires_at timestamptz,
      add column if not exists completed_at timestamptz;
  `);
}
