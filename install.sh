#!/bin/bash
# Called by the Makefile, as root.
cd "$(dirname "$0")" || exit 1
EXEC=/usr/local/libexec UNIT=/etc/systemd/system CONF=/etc/sec-find.conf STATE=/var/lib/sec-find
die() { echo "$*" >&2; exit 1; }
mode=$1 name=$2 url=${3:-} from=${4:-} key=${5:-}
[ "$(id -u)" = 0 ] || die "run as root"
[[ $name =~ ^[a-z][a-z0-9-]{0,30}$ ]] || die "bad account name"
home=/home/$name keys=/home/$name/.ssh/authorized_keys
owner=$(sed -n 's/^ACCOUNT=//p' "$CONF" 2>/dev/null)
[ -z "$owner" ] || [ "$owner" = "$name" ] || die "already installed for the account $owner"

if [ "$mode" = uninstall ]; then
	[ -n "$owner" ] || die "not installed"
	systemctl disable --now sec-find.socket
	rm -f "$UNIT/sec-find.socket" "$UNIT/sec-find@.service" "$EXEC/sec-find-entry" "$EXEC/sec-find-search" "$CONF"
	systemctl daemon-reload
	userdel "$name"; userdel sec-find-search
	rm -rf "$STATE" "$home" /var/cache/sec-find /var/cache/private/sec-find
	echo "removed"; exit 0
fi

if [ -z "$owner" ]; then
	[[ $url =~ ^https://[A-Za-z0-9./_-]+$ ]] || die "URL=https://... is needed"
	[[ $from =~ ^[0-9a-fA-F.:,/]+$ ]] || die "FROM=address of the calling server is needed"
	! id "$name" >/dev/null 2>&1 || die "the account $name exists already; choose another name"
	[ ! -e "$home" ] || die "$home exists already"
	useradd -r -M -d "$home" -s /bin/bash "$name" || die "useradd failed"
fi
[ -z "$key" ] || [[ $key =~ ^(ssh-ed25519|ecdsa-sha2-nistp[0-9]+|ssh-rsa)\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9@._-]+)?$ ]] || die "bad KEY"

set -e
# Everything belongs to root, so the account cannot change what it may run.
if [ -z "$owner" ]; then
	install -d -m 755 "$home" "$home/.ssh"
	opts="restrict,from=\"$from\",command=\"$EXEC/sec-find-entry\""
	if [ -n "$key" ]; then echo "$opts $key" >"$keys"
	else echo "#$opts PASTE-THE-PUBLIC-KEY-HERE-AND-REMOVE-THE-FIRST-CHARACTER" >"$keys"; fi
	chmod 644 "$keys"
	printf 'ACCOUNT=%s\nURL=%s\n' "$name" "$url" >"$CONF"
	chmod 644 "$CONF"
	install -d -m 755 "$STATE"
	install -m 600 -o "$name" /dev/null "$STATE/refused"
fi
id sec-find-search >/dev/null 2>&1 || useradd -r -M -d / -s /usr/sbin/nologin sec-find-search
install -d -m 755 "$EXEC"
install -m 755 sec-find-entry sec-find-search "$EXEC/"
sed "s/@ACCOUNT@/$name/" sec-find.socket >"$UNIT/sec-find.socket"
install -m 644 sec-find@.service "$UNIT/"
chmod 644 "$UNIT/sec-find.socket"
if command -v restorecon >/dev/null; then restorecon -RF "$home" "$EXEC" "$UNIT" "$CONF" "$STATE"; fi
systemctl daemon-reload
systemctl enable sec-find.socket
systemctl restart sec-find.socket
echo "installed. key file: $keys"
