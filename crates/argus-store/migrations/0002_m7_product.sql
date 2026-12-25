-- M7 product tables: API keys, registered images, audit/retention indexes.

CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE CHECK (char_length(key_hash) = 64),
    scopes TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX api_keys_prefix_idx ON api_keys (key_prefix);
CREATE INDEX api_keys_active_idx ON api_keys (key_hash) WHERE revoked_at IS NULL;

CREATE TABLE images (
    profile TEXT NOT NULL,
    image_id TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (char_length(sha256) = 64),
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (profile, image_id)
);

CREATE INDEX artifacts_created_idx ON artifacts (created_at);
CREATE INDEX analyses_finished_idx ON analyses (finished_at) WHERE finished_at IS NOT NULL;
CREATE INDEX audit_log_created_idx ON audit_log (created_at);
