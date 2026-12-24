#!/bin/sh
# The release link: the toolchain's own lld, and the functions that run next to each other.
#
# Cargo calls this as the linker (CARGO_TARGET_<triple>_LINKER, see the Dockerfile). It passes
# everything on to `cc`, adding only `-fuse-ld=lld` and, for the program named by $ORDER_FOR
# (default oxarium_backend), lld's --symbol-ordering-file. That file holds the symbols of the
# functions in $HOT_FUNCTIONS (default: hot-functions.txt beside this script), in the list's
# order: the paths there are turned into the symbols of the objects this link is given. A path
# that is new or gone is not moved, so an old list does no harm.
#
# Only the place of the functions changes, never their code: no profile is used for compiling,
# nothing else is passed. Without the list (or with an empty one) it links with lld the same way.
# The same list and the same objects give the same binary.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
host=$(rustc -vV | sed -n 's/^host: //p')
lld=$(rustc --print sysroot)/lib/rustlib/$host/bin/gcc-ld
if [ ! -x "$lld/ld.lld" ]; then
	echo "link.sh: the toolchain has no ld.lld in $lld" >&2
	exit 1
fi
list=${HOT_FUNCTIONS:-$here/hot-functions.txt}

# The arguments, those of a response file (@file) too, one per line: for finding the output and
# the objects only; cc gets "$@" unchanged.
args() {
	for a in "$@"; do
		case $a in
		@*) sed 's/^"\(.*\)"$/\1/' "${a#@}" ;;
		*) printf '%s\n' "$a" ;;
		esac
	done
}
out=$(args "$@" | awk 'prev == "-o" { print; exit } { prev = $0 }')

case $out in
*/deps/"${ORDER_FOR:-oxarium_backend}"-*) ;;
*) exec cc -fuse-ld=lld -B"$lld" "$@" ;;
esac
if [ ! -s "$list" ]; then
	exec cc -fuse-ld=lld -B"$lld" "$@"
fi

# Every function symbol the objects and archives define, as "path<TAB>symbol"; then those whose
# path is in the list, by the list's order (and by name within one path, for the same result).
order="$out.symbol-order"
args "$@" | while IFS= read -r a; do
	case $a in
	*.o | *.a | *.rlib) [ -f "$a" ] && nm -P --defined-only "$a" 2>/dev/null ;;
	esac
done |
	awk '$2 ~ /^[TtWw]$/ && $1 !~ /\.cold/ { print $1 }' |
	sort -u |
	awk -v mode=pair -f "$here/symbol-paths.awk" |
	awk -F '\t' 'NR == FNR { if (!($0 in rank)) rank[$0] = NR; next } ($1 in rank) { print rank[$1] "\t" $2 }' "$list" - |
	sort -t "$(printf '\t')" -k1,1n -k2,2 |
	cut -f2 >"$order"
echo "link.sh: $(wc -l <"$order") symbols of $(wc -l <"$list") paths in order for $out" >&2

exec cc -fuse-ld=lld -B"$lld" -Wl,--symbol-ordering-file="$order" -Wl,--no-warn-symbol-ordering "$@"
