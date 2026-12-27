#!/bin/bash
# Called by the Makefile, as root.
cd "$(dirname "$0")" || exit 1
EXEC=/usr/local/libexec UNIT=/etc/systemd/system CONF=/etc/sec-find.conf STATE=/var/lib/sec-find
die() { echo "$*" >&2; exit 1; }
mode=$1 name=$2 url=${3:-} from=${4:-} key=${5:-} nft=${6:-}
[ "$(id -u)" = 0 ] || die "run as root"
[[ $name =~ ^[a-z][a-z0-9-]{0,30}$ ]] || die "bad account name"
home=/home/$name keys=/home/$name/.ssh/authorized_keys
owner=$(sed -n 's/^ACCOUNT=//p' "$CONF" 2>/dev/null)
[ -z "$owner" ] || [ "$owner" = "$name" ] || die "already installed for the account $owner"

[ -n "$nft" ] || nft=$(sed -n 's/^NFT=//p' "$CONF" 2>/dev/null)
[ -z "$nft" ] || [[ $nft =~ ^(inet|ip)\ [A-Za-z0-9_-]+\ [A-Za-z0-9_-]+$ ]] || die "NFT must be like 'inet filter output'"

# The firewall. The rules are found by their comment; the uid may have changed.
RULES=/etc/nftables.d/zz-sec-find.nft		# zz: read after the file that creates the chain
nft_live() {
	nft -a list chain $nft 2>/dev/null | sed -n 's/.*comment "sec-find".*handle \([0-9]*\)$/\1/p'
}
nft_remove() {
	[ -n "$nft" ] || return 0
	rm -f "$RULES"
	for h in $(nft_live); do nft delete rule $nft handle "$h"; done
	! grep -ls 'comment "sec-find"' /etc/nftables.d/*.nft || echo "the file above has a rule for sec-find; remove it" >&2
	[ -z "$(nft_live)" ] || { echo "could not remove the firewall rule" >&2; return 1; }
}
nft_add() {
	local t; t=$(mktemp)
	cat >"$t" <<-EOF
		add table ${nft% *}
		add chain $nft
		insert rule $nft meta skuid $(id -u "$name") meta l4proto { tcp, udp } th dport { 53, 443 } accept comment "sec-find"
	EOF
	nft -c -f "$t" && nft_remove && nft -f "$t" && install -m 644 "$t" "$RULES" || { rm -f "$t"; return 1; }
	rm -f "$t"
}

remove() {
	systemctl disable --now sec-find.socket
	systemctl stop 'sec-find@*.service'
	rm -f "$UNIT/sec-find.socket" "$UNIT/sec-find@.service" "$EXEC/sec-find-entry" "$EXEC/sec-find-search"
	systemctl daemon-reload
	nft_remove || return 1
	for u in "$name" sec-find-search; do
		id "$u" >/dev/null 2>&1 || continue
		userdel "$u" || { echo "could not remove the account $u; try again" >&2; return 1; }
	done
	rm -rf "$STATE" "$home" /var/cache/sec-find
	rm -f "$CONF"		# last, so that an interrupted removal can be repeated
}

if [ "$mode" = uninstall ]; then
	[ -n "$owner" ] || die "not installed"
	remove || exit 1
	echo "removed"; exit 0
fi

if [ -n "$nft" ]; then
	nft list chain $nft >/dev/null || die "no such chain: $nft"
	grep -qs '^[[:space:]]*include "/etc/nftables.d/\*' /etc/nftables.conf /etc/sysconfig/nftables.conf || die "/etc/nftables.d is not read at boot"
fi
if [ -n "$owner" ]; then
	[ -z "$url$from$key" ] || die "already installed: URL, FROM and KEY are only for the first time. To change them, edit $CONF and $keys"
	{ id "$name" && [ -s "$keys" ] && [ -d "$STATE" ]; } >/dev/null 2>&1 || die "the setup is incomplete; run make $name.uninstall first"
else
	[[ $url =~ ^https://[A-Za-z0-9./_-]+$ ]] || die "URL=https://... is needed"
	[[ $from =~ ^[0-9a-fA-F.:,/]+$ && ! $from =~ /0+(,|$) ]] || die "FROM=address of the calling server is needed"
	[ -z "$key" ] || [[ $key =~ ^(ssh-ed25519|ecdsa-sha2-nistp[0-9]+|ssh-rsa)\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9@._-]+)?$ ]] || die "bad KEY"
	! id "$name" >/dev/null 2>&1 || die "the account $name exists already; choose another name"
	[ ! -e "$home" ] || die "$home exists already"
	trap 'echo "failed; removing what was installed" >&2; trap - EXIT; set +e; remove; exit 1' EXIT
	trap 'exit 1' INT TERM HUP
fi

set -e
# Everything belongs to root, so the account cannot change what it may run.
if [ -z "$owner" ]; then
	printf 'ACCOUNT=%s\nURL=%s\nNFT=%s\n' "$name" "$url" "$nft" >"$CONF"		# first, so that uninstall always works
	chmod 644 "$CONF"
	useradd -r -M -d "$home" -s /bin/bash "$name"
	install -d -m 755 "$STATE" "$home" "$home/.ssh"
	opts="restrict,from=\"$from\",command=\"$EXEC/sec-find-entry\""
	if [ -n "$key" ]; then echo "$opts $key" >"$keys"
	else echo "#$opts PASTE-THE-PUBLIC-KEY-HERE-AND-REMOVE-THE-FIRST-CHARACTER" >"$keys"; fi
	chmod 644 "$keys"
fi
for f in refused used; do
	[ -e "$STATE/$f" ] || install -m 600 -o "$name" /dev/null "$STATE/$f"
done
id sec-find-search >/dev/null 2>&1 || useradd -r -M -d / -s /usr/sbin/nologin sec-find-search
[ -d "$EXEC" ] || install -d -m 755 "$EXEC"
install -m 755 sec-find-entry sec-find-search "$EXEC/"
sed "s/@ACCOUNT@/$name/" sec-find.socket >"$UNIT/sec-find.socket"
install -m 644 sec-find@.service "$UNIT/"
chmod 644 "$UNIT/sec-find.socket"
if command -v restorecon >/dev/null; then
	restorecon -RF "$home" "$STATE" "$CONF" "$EXEC/sec-find-entry" "$EXEC/sec-find-search" "$UNIT/sec-find.socket" "$UNIT/sec-find@.service"
fi
systemctl daemon-reload
systemctl enable sec-find.socket
systemctl restart sec-find.socket
if [ -n "$nft" ]; then
	sed -i '/^NFT=/d' "$CONF"; echo "NFT=$nft" >>"$CONF"
	nft_add
fi
trap - EXIT
url=$(sed -n 's/^URL=//p' "$CONF")
runuser -u "$name" -- python3 -I -c 'import sys, urllib.request as u; u.urlopen(sys.argv[1], timeout=10)' "$url" 2>/dev/null ||
	echo "WARNING: $name cannot read $url. Does a firewall stop it? See NFT= in the README" >&2
echo "installed. key file: $keys"
