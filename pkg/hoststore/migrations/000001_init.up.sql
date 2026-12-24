CREATE TABLE groups (
  id         TEXT PRIMARY KEY,
  parent_id  TEXT REFERENCES groups(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  sort_order INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK (parent_id IS NULL OR parent_id <> id)
);

CREATE TABLE hosts (
  id             TEXT PRIMARY KEY,
  group_id       TEXT REFERENCES groups(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  host           TEXT NOT NULL DEFAULT '',
  user           TEXT NOT NULL DEFAULT '',
  port           INTEGER NOT NULL DEFAULT 0,
  keypath        TEXT NOT NULL DEFAULT '',
  password_enc   TEXT NOT NULL DEFAULT '',
  passphrase_enc TEXT NOT NULL DEFAULT '',
  jumper_id      TEXT REFERENCES hosts(id) ON DELETE RESTRICT,
  sort_order     INTEGER NOT NULL,
  row_version    INTEGER NOT NULL DEFAULT 1,
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL,
  CHECK (jumper_id IS NULL OR jumper_id <> id)
);

CREATE TABLE host_tags (
  host_id  TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  tag      TEXT NOT NULL,
  position INTEGER NOT NULL,
  PRIMARY KEY (host_id, tag)
);

CREATE TABLE store_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE host_keys (
  host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  key_type    TEXT NOT NULL,
  public_key  TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  PRIMARY KEY (host_id, key_type, public_key)
);

CREATE TABLE master_key_check (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  kdf        TEXT NOT NULL,
  salt       BLOB NOT NULL,
  rounds     INTEGER NOT NULL CHECK (rounds >= 100000),
  verifier   BLOB NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_groups_parent_sort   ON groups(parent_id, sort_order);
CREATE INDEX idx_hosts_group_sort     ON hosts(group_id, sort_order);
CREATE INDEX idx_hosts_jumper         ON hosts(jumper_id);
CREATE INDEX idx_host_tags_tag        ON host_tags(tag);
CREATE INDEX idx_host_keys_fingerprint ON host_keys(fingerprint);
