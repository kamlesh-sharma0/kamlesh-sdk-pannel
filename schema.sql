CREATE TABLE IF NOT EXISTS admins (
  id SERIAL PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS admin_sessions (
  token VARCHAR(128) NOT NULL PRIMARY KEY,
  admin_id INT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS client_sessions (
  token VARCHAR(128) NOT NULL PRIMARY KEY,
  client_id INT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS panel_settings (
  id INT PRIMARY KEY,
  app_name VARCHAR(128) DEFAULT 'Parallax Box',
  version VARCHAR(32) DEFAULT '1.0.0',
  maintenance SMALLINT DEFAULT 0,
  maintenance_msg TEXT,
  plugin_url TEXT,
  anogs_target_package VARCHAR(192) DEFAULT '',
  anogs_ret_offsets TEXT,
  license_keys_enabled SMALLINT DEFAULT 1,
  free_access_enabled SMALLINT DEFAULT 0,
  free_access_duration INT DEFAULT 3,
  free_access_max_loaders INT DEFAULT 1,
  emergency_safe_mode SMALLINT DEFAULT 0,
  emergency_safe_msg TEXT,
  broadcast_notice TEXT,
  broadcast_notice_id INT DEFAULT 0,
  telegram_bot_token TEXT,
  telegram_chat_id VARCHAR(128) DEFAULT '',
  telegram_alerts_enabled SMALLINT DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS license_keys (
  id SERIAL PRIMARY KEY,
  user_key VARCHAR(64) NOT NULL UNIQUE,
  device_id VARCHAR(256) DEFAULT NULL,
  duration_days INT DEFAULT 30,
  status VARCHAR(16) DEFAULT 'active',
  note VARCHAR(256) DEFAULT '',
  max_loaders INT DEFAULT 1,
  bound_packages TEXT,
  unique_devices INT DEFAULT 0,
  first_used_at TIMESTAMPTZ DEFAULT NULL,
  expires_at TIMESTAMPTZ DEFAULT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  account_type VARCHAR(16) DEFAULT 'own',
  client_username VARCHAR(64) DEFAULT NULL,
  plugin_url TEXT,
  update_apk_url TEXT,
  update_version VARCHAR(32) DEFAULT '1.0.0',
  update_changelog TEXT,
  package_configs TEXT,
  product_tag VARCHAR(16) DEFAULT 'FB'
);
CREATE INDEX IF NOT EXISTS idx_lk_device ON license_keys (device_id);
CREATE TABLE IF NOT EXISTS client_accounts (
  id SERIAL PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  user_key VARCHAR(64) DEFAULT NULL,
  role VARCHAR(16) DEFAULT 'buyer',
  status VARCHAR(16) DEFAULT 'active',
  duration_days INT DEFAULT 30,
  expires_at TIMESTAMPTZ DEFAULT NULL,
  referral_code VARCHAR(64) DEFAULT NULL,
  note VARCHAR(256) DEFAULT '',
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS referral_codes (
  id SERIAL PRIMARY KEY,
  code VARCHAR(64) NOT NULL UNIQUE,
  duration_days INT DEFAULT 30,
  usage_limit INT DEFAULT 1,
  used_count INT DEFAULT 0,
  note VARCHAR(256) DEFAULT '',
  status VARCHAR(16) DEFAULT 'active',
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS sdk_devices (
  id SERIAL PRIMARY KEY,
  user_key VARCHAR(64) NOT NULL,
  device_id VARCHAR(256) NOT NULL,
  package_name VARCHAR(128) DEFAULT '',
  last_seen TIMESTAMPTZ DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_device ON sdk_devices (user_key, device_id);
CREATE TABLE IF NOT EXISTS crash_reports (
  id SERIAL PRIMARY KEY,
  brand VARCHAR(64) DEFAULT 'Unknown',
  model VARCHAR(128) DEFAULT 'Unknown',
  android_version VARCHAR(32) DEFAULT 'Unknown',
  sdk_int INT DEFAULT 0,
  app_version VARCHAR(32) DEFAULT '1.0.0',
  crash_type VARCHAR(128) DEFAULT 'Unknown',
  crash_category VARCHAR(32) DEFAULT 'java',
  so_name VARCHAR(128) DEFAULT NULL,
  fault_offset VARCHAR(64) DEFAULT NULL,
  user_key VARCHAR(64) DEFAULT NULL,
  client_username VARCHAR(64) DEFAULT NULL,
  stacktrace TEXT,
  device_id VARCHAR(256) DEFAULT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS game_offsets (
  id SERIAL PRIMARY KEY,
  game_pkg VARCHAR(192) NOT NULL,
  version_tag VARCHAR(64) DEFAULT 'default',
  build_id VARCHAR(64) DEFAULT '',
  offsets TEXT,
  enabled SMALLINT DEFAULT 1,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS hwid_blacklist (
  id SERIAL PRIMARY KEY,
  device_id VARCHAR(256) NOT NULL UNIQUE,
  reason VARCHAR(256) DEFAULT 'Unauthorized activity or leak attempt',
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS activity_logs (
  id SERIAL PRIMARY KEY,
  action VARCHAR(120) NOT NULL,
  detail VARCHAR(500) DEFAULT '',
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS panel_files (
  id SERIAL PRIMARY KEY,
  title VARCHAR(128) NOT NULL,
  version VARCHAR(32) NOT NULL,
  file_type VARCHAR(32) DEFAULT 'apk',
  download_url TEXT NOT NULL,
  changelog TEXT,
  force_update SMALLINT DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS login_attempts (
  id SERIAL PRIMARY KEY,
  bucket VARCHAR(128) NOT NULL,
  ip_hash VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_bucket ON login_attempts (bucket);
CREATE INDEX IF NOT EXISTS idx_created ON login_attempts (created_at);
CREATE TABLE IF NOT EXISTS uploads (
  id SERIAL PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  path VARCHAR(512) NOT NULL,
  size INT DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS signature_attestations (
  id SERIAL PRIMARY KEY,
  user_key VARCHAR(64) DEFAULT '',
  device_id VARCHAR(256) DEFAULT '',
  package_name VARCHAR(192) DEFAULT '',
  signature_sha256 VARCHAR(128) DEFAULT '',
  verdict VARCHAR(32) NOT NULL,
  detail TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sig_dev ON signature_attestations (device_id, id);
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='license_keys' AND column_name='signature_mode') THEN ALTER TABLE license_keys ADD COLUMN signature_mode VARCHAR(16) DEFAULT 'auto'; END IF; END $$;

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='license_keys' AND column_name='signature_sha256') THEN ALTER TABLE license_keys ADD COLUMN signature_sha256 TEXT DEFAULT ''; END IF; END $$;

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='license_keys' AND column_name='signature_bound_at') THEN ALTER TABLE license_keys ADD COLUMN signature_bound_at TIMESTAMPTZ DEFAULT NULL; END IF; END $$;

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='license_keys' AND column_name='signature_last_seen') THEN ALTER TABLE license_keys ADD COLUMN signature_last_seen VARCHAR(128) DEFAULT ''; END IF; END $$;

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='panel_settings' AND column_name='signature_mode') THEN ALTER TABLE panel_settings ADD COLUMN signature_mode VARCHAR(16) DEFAULT 'auto'; END IF; END $$;

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='panel_settings' AND column_name='signature_sha256') THEN ALTER TABLE panel_settings ADD COLUMN signature_sha256 TEXT DEFAULT ''; END IF; END $$;
