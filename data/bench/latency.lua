-- wrk prints p50, p75, p90 and p99; compare.sh also wants p95.
function done(summary, latency, requests)
  io.write(string.format("p95 %.2fms\n", latency:percentile(95) / 1000))
end
