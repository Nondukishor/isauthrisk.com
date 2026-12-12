-- PostgreSQL-backed per-IP and global HTTP rate-limiting counters shared across stateless replicas.
-- Keys are 32-byte HMAC-SHA256 digests so raw client IP addresses are never stored in plaintext.
CREATE TABLE IF NOT EXISTS http_rate_limits (
    bucket_hash bytea PRIMARY KEY CHECK (octet_length(bucket_hash) = 32),
    hits integer NOT NULL CHECK (hits > 0),
    window_started_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS http_rate_limits_expires_idx
    ON http_rate_limits (expires_at);
