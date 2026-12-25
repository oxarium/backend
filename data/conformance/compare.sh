#!/usr/bin/env bash
# The same requests to oxa-data and to PostgREST (data/conformance/requests.txt), the answers
# compared: status, Content-Range, media type and body (JSON with its keys sorted, else as is). A body that
# differs only in what a database error may tell a visitor is named `withheld`, not `body`.
# A difference that known-differences.json does not list fails the run, and so does an entry that
# no difference needs any more.
#
# A line is a request, then ` ## ` and a header, or `body: ` and the JSON body sent with it.
#
# compare.sh <oxa-data base url> <postgrest base url> <requests> <known differences> <out dir>
set -euo pipefail
OXA=$1 PGRST=$2 REQUESTS=$3 KNOWN=$4 OUT=$5
mkdir -p "$OUT"
: > "$OUT/differences.txt"
: > "$OUT/answers.txt"

# The known differences, one "request<TAB>field" a line: a request is the line of requests.txt, or
# its beginning when it ends with *; a field is status, content-range, content-type, body, withheld or *.
mapfile -t known < <(jq -r '.differences[] | [.request, (.field // "*")] | @tsv' "$KNOWN")
declare -A used=()

encode() { # what a client library encodes (URLSearchParams): spaces, quotes, brackets, < and >
  sed -e 's/ /%20/g' -e 's/"/%22/g' -e 's/\\/%5C/g' -e 's/{/%7B/g' -e 's/}/%7D/g' -e 's/</%3C/g' \
      -e 's/>/%3E/g' -e 's/\[/%5B/g' -e 's/\]/%5D/g' -e 's/\^/%5E/g' -e 's/|/%7C/g' <<< "$1"
}

ask() { # server base method target headers… → "status<TAB>content-range<TAB>media type" and the body in $tmp/body
  local base=$1 method=$2 target=$3; shift 3
  local args=(-s -o "$tmp/body" -D "$tmp/head" -w '%{http_code}' --globoff --max-time 20)
  if [ "$method" = HEAD ]; then args+=(--head); else args+=(-X "$method"); fi
  local status
  status=$(curl "${args[@]}" "$@" "$base$target") || true
  local range type
  range=$(tr -d '\r' < "$tmp/head" | awk -F': ' 'tolower($1) == "content-range" { print $2 }' | tail -1)
  type=$(tr -d '\r' < "$tmp/head" | awk -F': ' 'tolower($1) == "content-type" { print $2 }' | tail -1 | cut -d';' -f1)
  if [ "$method" = HEAD ]; then : > "$tmp/body"; fi
  printf '%s\t%s\t%s' "$status" "$range" "$type"
}

body() { # the body as compared
  if jq -e . "$1" > /dev/null 2>&1; then jq -cS . "$1"; else cat "$1"; fi
}

told() { # of an error of Postgres (its code has five characters): the code and the message without the value it
  # quotes; what a constraint's message quotes are names, so that one stays whole
  jq -cS 'if type == "object" and (.code | type) == "string" and (.code | test("^[0-9A-Z]{5}$"))
          then {code, message: (if .code | startswith("23") then .message
                                else .message | gsub("(: )?\"[^\"]*\" ?"; "") end)}
          else . end' <<< "$1" 2> /dev/null || printf '%s' "$1"
}

is_known() { # request field
  local i req field
  for i in "${!known[@]}"; do
    IFS=$'\t' read -r req field <<< "${known[$i]}"
    if [[ ($1 == "$req" || ($req == *'*' && $1 == "${req%'*'}"*)) && ($field == '*' || $2 == "$field") ]]; then
      used[$i]=1
      return 0
    fi
  done
  return 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
total=0 same=0 listed=0 new=0
while IFS= read -r line || [ -n "$line" ]; do
  [[ -z $line || $line == \#* ]] && continue
  total=$((total + 1))
  rest=$line parts=()
  while [[ $rest == *" ## "* ]]; do parts+=("${rest%% ## *}"); rest=${rest#* ## }; done
  parts+=("$rest")
  request=${parts[0]} method=${request%% *} target=${request#* }
  headers=()
  for h in "${parts[@]:1}"; do
    if [[ $h == 'body: '* ]]; then
      headers+=(--data-binary "${h#body: }" -H 'Content-Type: application/json')
    else
      headers+=(-H "$h")
    fi
  done
  target=$(encode "$target")

  IFS=$'\t' read -r o_status o_range o_type <<< "$(ask "$OXA" "$method" "$target" -H 'Host: bench.local' -H 'apikey: bench' "${headers[@]}")"
  o_body=$(body "$tmp/body")
  IFS=$'\t' read -r p_status p_range p_type <<< "$(ask "$PGRST" "$method" "$target" "${headers[@]}")"
  p_body=$(body "$tmp/body")
  printf '%s\n  oxa-data:  %s %s %s %.2000s\n  postgrest: %s %s %s %.2000s\n' "$line" \
    "$o_status" "${o_range:--}" "${o_type:--}" "$o_body" "$p_status" "${p_range:--}" "${p_type:--}" "$p_body" >> "$OUT/answers.txt"

  differs=()
  [ "$o_status" = "$p_status" ] || differs+=(status)
  [ "$o_range" = "$p_range" ] || differs+=(content-range)
  [ "$o_type" = "$p_type" ] || differs+=(content-type)
  if [ "$o_body" != "$p_body" ]; then
    if [ "$(told "$o_body")" = "$(told "$p_body")" ]; then differs+=(withheld); else differs+=(body); fi
  fi
  if [ ${#differs[@]} = 0 ]; then same=$((same + 1)); continue; fi
  unlisted=()
  for f in "${differs[@]}"; do is_known "$line" "$f" || unlisted+=("$f"); done
  if [ ${#unlisted[@]} = 0 ]; then listed=$((listed + 1)); tag=known; else new=$((new + 1)); tag="NEW (${unlisted[*]})"; fi
  printf '%s: %s\n  oxa-data:  %s %s %s %.2000s\n  postgrest: %s %s %s %.2000s\n' "$tag" "$line" \
    "$o_status" "${o_range:--}" "${o_type:--}" "$o_body" "$p_status" "${p_range:--}" "${p_type:--}" "$p_body" \
    >> "$OUT/differences.txt"
done < "$REQUESTS"

stale=0
for i in "${!known[@]}"; do
  if [ -z "${used[$i]:-}" ]; then
    stale=$((stale + 1))
    printf 'STALE: no difference needs %s\n' "${known[$i]}" >> "$OUT/differences.txt"
  fi
done
grep -v '^  ' "$OUT/differences.txt" | sed 's/^/  /' || true
echo "conformance: $total requests, $same the same, $listed known differences, $new new, $stale stale entries"
[ "$new" = 0 ] && [ "$stale" = 0 ]
