# The desktop supplies only a closed action, two decimal IDs, two lowercase
# hex digests and a monotonic expiry as positional parameters. Never execute
# anything from a user-writable app as administrator, even after checking it.
set -eu
umask 077
cd /
src=/Applications/JetClash.app/Contents/MacOS/jetclash-service
test -f "$src" && test ! -L "$src" || exit 1
dir=$(/usr/bin/mktemp -d /private/var/db/jetclash-install.XXXXXXXX)
tool="$dir/jetclash-service"
trap '/bin/rm -f "$tool"; /bin/rmdir "$dir"' EXIT
(ulimit -f 262144; /usr/bin/install -o root -g wheel -m 0500 "$src" "$tool")
test -f "$tool" && test ! -L "$tool" || exit 1
result=$(/usr/bin/openssl dgst -sha256 -r "$tool")
test "${result%% *}" = "$5"
/usr/bin/env -i HOME=/var/root PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C "$tool" "$@"
