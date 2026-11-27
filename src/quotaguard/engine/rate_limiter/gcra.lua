-- GCRA (Generic Cell Rate Algorithm) atomic Lua script for Redis rate limiting.
--
-- Algorithm: https://en.wikipedia.org/wiki/Generic_cell_rate_algorithm
--
-- KEYS[1] = rate limiter key (e.g. "gcra:org:<org_id>:rps")
-- ARGV[1] = emission interval in microseconds (1_000_000 / rate)
-- ARGV[2] = burst tolerance in microseconds (burst_capacity * emission_interval)
-- ARGV[3] = current timestamp in microseconds (from Redis TIME command)
-- ARGV[4] = TTL for the key in seconds (window size + buffer)
--
-- Returns:
--   {1, remaining_burst, next_reset_us}  → ALLOW
--   {0, 0, retry_after_us}              → DENY

local tat_key = KEYS[1]
local emission_interval = tonumber(ARGV[1])
local burst_tolerance    = tonumber(ARGV[2])
local now_us             = tonumber(ARGV[3])
local ttl_seconds        = tonumber(ARGV[4])

-- Load current Theoretical Arrival Time (TAT) from Redis
local tat_raw = redis.call("GET", tat_key)
local tat = tat_raw and tonumber(tat_raw) or now_us

-- GCRA core logic:
-- tat_base = max(now, stored_tat)
-- new_tat  = tat_base + emission_interval
-- If new_tat - now > burst_tolerance + emission_interval → DENY
local tat_base  = math.max(now_us, tat)
local new_tat   = tat_base + emission_interval
local allow_at  = new_tat - burst_tolerance

if allow_at > now_us then
    -- Compute exact retry delay in microseconds
    local retry_after_us = allow_at - now_us
    return {0, 0, retry_after_us}
end

-- Allow: commit new TAT to Redis with TTL
redis.call("SET", tat_key, new_tat, "EX", ttl_seconds)

-- Remaining burst capacity approximation
local remaining_us = burst_tolerance - (new_tat - now_us)
local remaining = math.floor(remaining_us / emission_interval)

return {1, remaining, new_tat}
