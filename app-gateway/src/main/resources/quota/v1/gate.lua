-- ArMoney admission protocol v1. Bootstrap only loads these exact bytes.
-- No identity/session/capability or financial data belongs in this store.
local function integer(s, maximum)
  if type(s) ~= 'string' or #s > 16 or not (s == '0' or string.match(s, '^[1-9][0-9]*$')) then return nil end
  local n = tonumber(s)
  if not n or n > maximum or n < 0 or n ~= math.floor(n) then return nil end
  return n
end
local function kind(key) return redis.call('TYPE', key).ok end
local now = 0
local window = 0
local function unavailable() return {-1, now, window} end
if #KEYS ~= 3 or KEYS[1] ~= 'armoney:quota:v1:meta' or KEYS[2] ~= 'armoney:quota:v1:state' or KEYS[3] ~= 'armoney:quota:v1:owners' then return unavailable() end
if #ARGV ~= 3 or (ARGV[1] ~= 'AUTH' and ARGV[1] ~= 'ASSISTANT') then return unavailable() end
if ARGV[1] == 'AUTH' and ARGV[2] ~= '' then return unavailable() end
if ARGV[1] == 'ASSISTANT' and (#ARGV[2] ~= 43 or not string.match(ARGV[2], '^[A-Za-z0-9_%-]+$')) then return unavailable() end
if #ARGV[3] ~= 40 or not string.match(ARGV[3], '^[0-9a-f]+$') then return unavailable() end
local time = redis.call('TIME')
local seconds = integer(time[1], 4102444800)
local micros = integer(time[2], 999999)
if not seconds or not micros then return unavailable() end
now = seconds * 1000000 + micros
window = math.floor(now / 60000000)
if kind(KEYS[1]) ~= 'hash' or kind(KEYS[2]) ~= 'hash' then return unavailable() end
local owner_kind = kind(KEYS[3])
if owner_kind ~= 'none' and owner_kind ~= 'hash' then return unavailable() end
if redis.call('PTTL', KEYS[1]) ~= -1 or redis.call('PTTL', KEYS[2]) ~= -1 then return unavailable() end
if redis.call('PTTL', KEYS[3]) ~= (owner_kind == 'none' and -2 or -1) then return unavailable() end
if redis.call('HLEN', KEYS[1]) ~= 4 or redis.call('HLEN', KEYS[2]) ~= 5 then return unavailable() end
local meta = redis.call('HMGET', KEYS[1], 'protocol', 'boot_id', 'script_sha1', 'not_before_us')
local not_before = integer(meta[4], 4102444800000000)
if meta[1] ~= '1' or not meta[2] or #meta[2] ~= 32 or not string.match(meta[2], '^[0-9a-f]+$') or meta[3] ~= ARGV[3] or not not_before or now < not_before then return unavailable() end
local state = redis.call('HMGET', KEYS[2], 'phase', 'window', 'last_us', 'auth_count', 'owner_count')
local previous = integer(state[2], 68374080)
local last = integer(state[3], 4102444800000000)
local auth = integer(state[4], 60)
local owners = integer(state[5], 4096)
if state[1] ~= 'ACTIVE' or not previous or not last or not auth or not owners or previous ~= math.floor(last / 60000000) or now < last or redis.call('HLEN', KEYS[3]) ~= owners then return unavailable() end
local owner_count = 0
if ARGV[1] == 'ASSISTANT' then
  local stored = redis.call('HMGET', KEYS[3], ARGV[2])[1]
  if stored then
    owner_count = integer(stored, 10)
    if not owner_count or owner_count < 1 then return unavailable() end
  end
end
local now_text = string.format('%.0f', now)
if window > previous then
  -- A failed partial rotation remains fenced; a request never repairs it.
  redis.call('HSET', KEYS[2], 'phase', 'ROTATING', 'last_us', now_text)
  redis.call('DEL', KEYS[3])
  redis.call('HSET', KEYS[2], 'phase', 'ACTIVE', 'window', string.format('%.0f', window), 'auth_count', '0', 'owner_count', '0')
  auth = 0
  owners = 0
  owner_count = 0
else
  redis.call('HSET', KEYS[2], 'last_us', now_text)
end
if ARGV[1] == 'AUTH' then
  if auth >= 60 then return {0, now, window} end
  redis.call('HINCRBY', KEYS[2], 'auth_count', 1)
else
  -- Existing owners retain their slots even when the registry is full.
  if owner_count >= 10 or (owner_count == 0 and owners >= 4096) then return {0, now, window} end
  redis.call('HINCRBY', KEYS[3], ARGV[2], 1)
  if owner_count == 0 then redis.call('HINCRBY', KEYS[2], 'owner_count', 1) end
end
return {1, now, window}
