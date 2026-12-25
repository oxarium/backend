-- One kind of write per wrk run (data/bench/compare.sh). KIND names it; a delete run takes the keys
-- from BASE up, each of the THREADS threads every THREADS-th one, so no key is asked twice.
local kind = os.getenv("KIND")
local base = tonumber(os.getenv("BASE") or "0")
local step = tonumber(os.getenv("THREADS") or "4")
local threads = 0

function setup(thread)
  thread:set("tid", threads)
  threads = threads + 1
end

local key, hundred

function init(args)
  key = base + tid
  wrk.headers["Content-Type"] = "application/json"
  if kind == "upsert" then
    wrk.headers["Prefer"] = "resolution=merge-duplicates"
  end
  local rows = {}
  for i = 1, 100 do
    rows[i] = '{"body":"row ' .. i .. '","n":' .. i .. '}'
  end
  hundred = "[" .. table.concat(rows, ",") .. "]"
  math.randomseed(os.time() * 16 + tid)
end

function request()
  key = key + step
  if kind == "insert1" then
    return wrk.format("POST", wrk.path, nil, '{"body":"one","n":1}')
  elseif kind == "insert100" then
    return wrk.format("POST", wrk.path, nil, hundred)
  elseif kind == "upsert" then
    local id = math.random(1, 100000)
    return wrk.format("POST", wrk.path, nil, '{"id":' .. id .. ',"v":"merged","n":' .. id .. '}')
  elseif kind == "patch" then
    local id = math.random(1, 100000)
    return wrk.format("PATCH", wrk.path .. "?id=eq." .. id, nil, '{"n":' .. key .. '}')
  elseif kind == "delete" then
    return wrk.format("DELETE", wrk.path .. "?id=eq." .. key, nil, nil)
  elseif kind == "rpc" then
    return wrk.format("POST", wrk.path, nil, '{"a":' .. (key % 1000) .. ',"b":2}')
  end
end

function done(summary, latency, requests)
  io.write(string.format("p95 %.2fms\n", latency:percentile(95) / 1000))
end
