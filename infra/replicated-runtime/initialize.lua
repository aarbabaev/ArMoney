-- Reviewed privileged bootstrap, never called by request handling.
-- KEYS must be the complete fixed DB0 protocol namespace. ARGV contains only
-- independently generated boot_id and the provenance-verified gate SHA1.
-- Atomic execution is not rollback: an OOM after one HSET leaves partial state
-- that this script and gate.lua reject. Never repair or reset that state here.
local meta = 'armoney:quota:v1:meta'
local state = 'armoney:quota:v1:state'
local owners = 'armoney:quota:v1:owners'
if #KEYS ~= 3 or KEYS[1] ~= meta or KEYS[2] ~= state or KEYS[3] ~= owners then
    return redis.error_reply('QUOTA_INIT_KEYS')
end
if #ARGV ~= 2 or #ARGV[1] ~= 32 or not string.match(ARGV[1], '^[0-9a-f]+$')
    or #ARGV[2] ~= 40 or not string.match(ARGV[2], '^[0-9a-f]+$') then
    return redis.error_reply('QUOTA_INIT_PROVENANCE')
end
-- The initializer client must use DB0 (no SELECT permission). DBSIZE also
-- refuses unrelated state; no existing namespace is adopted or overwritten.
if redis.call('DBSIZE') ~= 0 or redis.call('EXISTS', meta, state, owners) ~= 0 then
    return redis.error_reply('QUOTA_INIT_NOT_EMPTY')
end
local now = redis.call('TIME')
local seconds = tonumber(now[1])
local micros = tonumber(now[2])
if not seconds or not micros or seconds < 0 or micros < 0 or micros > 999999 then
    return redis.error_reply('QUOTA_INIT_TIME')
end
local us = seconds * 1000000 + micros
-- Keep exact integer arithmetic within the Lua IEEE-754 integer range.
if us > 9007199194740991 then
    return redis.error_reply('QUOTA_INIT_TIME_RANGE')
end
local window = math.floor(us / 60000000)
local not_before = (window + 1) * 60000000
local function decimal(value) return string.format('%.0f', value) end
redis.call('HSET', meta, 'protocol', '1', 'boot_id', ARGV[1],
    'script_sha1', ARGV[2], 'not_before_us', decimal(not_before))
redis.call('HSET', state, 'phase', 'ACTIVE', 'window', decimal(window),
    'last_us', decimal(us), 'auth_count', '0', 'owner_count', '0')
-- Owners remains absent, as required when owner_count=0. No TTL is installed.
return { 'INITIALIZED', decimal(not_before), ARGV[1], ARGV[2] }
