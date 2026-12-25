-- Initial ARGUS schema: samples, analyses, artifacts, audit log.

CREATE TABLE samples (
    sha256 TEXT PRIMARY KEY CHECK (char_length(sha256) = 64),
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    original_filename TEXT NOT NULL,
    content_type TEXT,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE analyses (
    id UUID PRIMARY KEY,
    sample_sha256 TEXT NOT NULL REFERENCES samples (sha256) ON DELETE RESTRICT,
    status TEXT NOT NULL,
    profile TEXT NOT NULL,
    image_id TEXT,
    network_mode TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    worker_id TEXT,
    lease_expires_at TIMESTAMPTZ,
    cancel_requested_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    error_code TEXT,
    error_message TEXT
);

CREATE INDEX analyses_status_created_idx ON analyses (status, created_at, id);
CREATE INDEX analyses_lease_idx ON analyses (lease_expires_at) WHERE lease_expires_at IS NOT NULL;
CREATE INDEX analyses_sample_idx ON analyses (sample_sha256);

CREATE TABLE artifacts (
    analysis_id UUID NOT NULL REFERENCES analyses (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (char_length(sha256) = 64),
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    content_type TEXT,
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (analysis_id, kind)
);

CREATE TABLE audit_log (
    id BIGSERIAL PRIMARY KEY,
    actor TEXT,
    action TEXT NOT NULL,
    resource TEXT,
    request_id TEXT,
    created_at TIMESTAMPTZ NOT NULL
);
