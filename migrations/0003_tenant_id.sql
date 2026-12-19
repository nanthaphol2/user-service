-- Every user belongs to a tenant. Added nullable, backfilled, then made NOT NULL so
-- the migration works on databases that already have users. No default: an insert
-- that forgets the tenant must fail.
ALTER TABLE users ADD COLUMN tenant_id UUID;
UPDATE users SET tenant_id = '00000000-0000-0000-0000-000000000000' WHERE tenant_id IS NULL;
ALTER TABLE users ALTER COLUMN tenant_id SET NOT NULL;

-- Usernames are unique per tenant. Same index name, so the app's constraint mapping holds.
DROP INDEX users_username_active_uq;
CREATE UNIQUE INDEX users_username_active_uq
    ON users (tenant_id, lower(username)) WHERE deleted_at IS NULL;
