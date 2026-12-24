# Names of functions as their paths, without the hash: one per line in, one per line out.
#
#   awk -f symbol-paths.awk                 names in, paths out (the profile's names, for the list)
#   awk -v mode=pair -f symbol-paths.awk    symbols in, "path<TAB>symbol" out (for the link)
#
# Rust's legacy symbols (_ZN…E) carry a hash that changes with every version; their path does not:
#   _ZN4core3fmt9Formatter3pad17h0123456789abcdefE   ->  core::fmt::Formatter::pad
#   _ZN66_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h…E
#                                                    ->  <alloc::vec::Vec<T> as core::ops::drop::Drop>::drop
# Instances of one generic function share their path (the types are in the hash): they are moved
# together. A profile's name of a local function ("file;symbol", or "file:symbol") counts from the symbol on. A name
# that is not Rust's (C, assembly) is its own path. Release builds use the legacy mangling.

function decode(s) {
	gsub(/\$LT\$/, "<", s); gsub(/\$GT\$/, ">", s); gsub(/\$RF\$/, "\\&", s); gsub(/\$BP\$/, "*", s)
	gsub(/\$C\$/, ",", s); gsub(/\$SP\$/, "@", s); gsub(/\$LP\$/, "(", s); gsub(/\$RP\$/, ")", s)
	gsub(/\$u20\$/, " ", s); gsub(/\$u27\$/, "'", s); gsub(/\$u3b\$/, ";", s); gsub(/\$u5b\$/, "[", s)
	gsub(/\$u5d\$/, "]", s); gsub(/\$u7b\$/, "{", s); gsub(/\$u7d\$/, "}", s); gsub(/\$u7e\$/, "~", s)
	gsub(/\.\./, "::", s)
	return s
}

function path(name,   at, s, out, n, id, parts) {
	at = index(name, "_ZN")
	if (at == 0) {
		# "file;name" (or "file:name" from an older LLVM): the name.
		n = split(name, parts, /[;:]/)
		return parts[n]
	}
	s = substr(name, at + 3)
	out = ""
	while (s ~ /^[0-9]/) {
		match(s, /^[0-9]+/)
		n = substr(s, 1, RLENGTH) + 0
		id = substr(s, RLENGTH + 1, n)
		s = substr(s, RLENGTH + 1 + n)
		# The last element: h and 16 hex digits, then the end (E, maybe ".llvm.…" after it).
		if (substr(s, 1, 1) == "E" && length(id) == 17 && id ~ /^h[0-9a-f]+$/)
			break
		if (substr(id, 1, 2) == "_$")
			id = substr(id, 2)
		out = out (out == "" ? "" : "::") id
	}
	return decode(out)
}

NF {
	if (mode == "pair")
		print path($0) "\t" $0
	else
		print path($0)
}
