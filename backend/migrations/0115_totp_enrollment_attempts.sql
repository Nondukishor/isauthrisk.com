-- Cap failed verification attempts during pending TOTP enrollment.
ALTER TABLE user_totp
    ADD COLUMN IF NOT EXISTS setup_attempts integer NOT NULL DEFAULT 0 CHECK (setup_attempts >= 0);
