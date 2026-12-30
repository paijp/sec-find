# sec-find

Answers "is this software on that server?" over ssh, so that an automated
caller (such as an AI agent) can check a host and its podman containers without
getting a root shell.

**Status: a prototype. `make test` passes, and it has been tried on one Rocky
Linux 10 (SELinux permissive) and one Debian 13 server.**

## What the caller can do

| `do` | Answer |
|---|---|
| `status` | version of sec-find, kernel, boot time, loaded and blocked modules, services, containers; for failed units also the kind of failure, the exit status and the time, but no log text |
| `packages` | name and version of rpm, dpkg and apk packages, per container |
| `find` | **counts only**: files that match `name`, `path` (globs) and contain `text` (Python regular expression), per container |

The caller cannot run commands, change files or read their contents.

## How a request is approved

Two servers are needed besides the one that is searched, and neither should be
able to log in to the other:

- the **approval page**, a static file on an https server
- the **caller**, which holds the ssh key

1. Write the SHA-256 of the request to the approval page.
2. Within 5 minutes, send the request over ssh.
3. The searched host fetches the page. It searches only if the hash is there and
   was not used on this host before.

**Compute the hash on a machine that is not the caller**, from a request that you
wrote yourself. An attacker on the caller could otherwise show you the hash of
their own request. Replace the whole page each time instead of adding to it, and
empty it afterwards.

| What an attacker has | What they can do |
|---|---|
| the ssh key, or the caller | use an approved request before you do, and falsify the answers that pass through the caller |
| the approval page | nothing |
| both | ask anything: see package versions, and guess file contents with many yes/no questions |

Password hashes (`shadow`), the private files in `.ssh` and PEM files with a
private key are not searched for `text`; they are counted as `withheld`. Other
secrets, such as passwords in the settings of a web application, are not
protected in this way.

Refused requests are logged, and their number is shown with each approved one.

## Install

On each host to be searched, as root, in a directory that only root can write:

```
make ACCOUNT.install URL=https://www.example.com/PATH FROM=192.0.2.1
```

`ACCOUNT` is a new account name of your choice, `URL` the approval page and
`FROM` the address of the caller. They are kept in `/etc`, not here. Then put
the caller's public key in `/home/ACCOUNT/.ssh/authorized_keys`, where a line is
prepared, or give it as `KEY='ssh-ed25519 ...'`.

To update, check out the version you have reviewed and run `make ACCOUNT.install`
without `URL`, `FROM` and `KEY`. To see from the caller whether a host was forgotten,
compare the line `sec-find:` of `status` with
`sha256sum sec-find-search sec-find-entry sec-find@.service | cut -c1-12`. A
version without this line is older. This finds forgotten updates, not a host
that lies. To change those, edit the two files in place.
To remove everything, `make ACCOUNT.uninstall`.

If nftables filters outgoing traffic on the host, add `NFT='inet TABLE CHAIN'`,
with the names of the output chain. This allows the account DNS and https with a
rule in `/etc/nftables.d/zz-sec-find.nft`, and `uninstall` removes it again. It
can also be given later, without `URL`, `FROM` and `KEY`. With another firewall,
do the same by hand. `install` warns if the account cannot read the approval page.

## Use

```
r='{"nonce":"'$(openssl rand -hex 16)'","do":"find","name":"*.php","text":"adminer\\.org"}'
printf %s "$r" | sha256sum | cut -d' ' -f1      # not on the caller; write this to the approval page
printf %s "$r" | ssh -T ACCOUNT@host            # on the caller
```

Optional: `"place"` (a name from the answer, such as `HOST`, a container or `volume:NAME`), `"ignorecase": true`.

| Column of `find` | Meaning |
|---|---|
| `files` | matching files |
| `other` | matching directories and symbolic links (not with `text`) |
| `unreadable` | could not be read, took too long, or directories more than 100 deep |
| `too_big` | not searched for `text`: over 20 MB, or over 200 MB if `name` or `path` has no wildcard (`*`, `?`, `[`) |
| `withheld` | keys and password hashes, not searched for `text` |
| `skipped` | mounted network, fuse and other unusual file systems, not searched |

To look into a file over 20 MB, such as a library, give its exact name:
`"name":"libnode.so.127","text":"node-v22\\.24\\.0"`. Symbolic links are not
followed, so give the name of the file itself.

Files up to 20 MB are read into memory, larger ones are mapped (`mmap`), which
needs little memory of its own. Mapping is not used for all files because the
search of the whole place ends with `UNKNOWN` if a mapped file becomes shorter
meanwhile. That can happen to one of the many files of a wide search, such as a
log, but hardly to a library that was given by name.

Searching for `text` reads every matching file, which can take minutes for a large
host, because reading is limited to 30 MB/s. Give `name` or `path` too where possible. A place is given up after 15
minutes, with `UNKNOWN`. Closing the ssh connection stops the search.

**"0 files" means "not there" only if** the answer ends with `# END`, has no
`UNKNOWN`, the last four columns are 0 or explained, and the state is not
`not-mounted(inexact)`. Somebody who is root in a container can cause `UNKNOWN`
for that container and its volumes, and for `HOST` if a directory of the host is
mounted into the container.

## What it does not see

- Containers of ordinary users, and those of Docker, are searched as plain files
  and counted under `HOST`; `packages` does not list them.
- A container that another program also mounts somewhere else, such as in `/run`,
  is counted under `HOST` too.
- Files directly in `/dev` of the host (`/dev/shm` is searched).
- Memory file systems mounted inside a container (often `/run` and `/tmp`), and
  programs that run after their file was deleted.
- `not-mounted` containers (stopped ones, and the helper container of a pod) are
  read layer by layer: some deleted files may be counted, and renamed files or
  directories may be missed. To be sure, search while the container is running.
  Just after a boot, containers that have not started yet are shown this way.
- Contents of archives and databases, and images without a container.
- Software that was not installed as a package is not in `packages`; use `find`.

## How it is confined

- **ssh side**: `restrict,from=,command=` in a key file that belongs to root.
  The program ignores `SSH_ORIGINAL_COMMAND`. This part may use the network.
- **search side**: a systemd service that is not root. It has
  `CAP_DAC_READ_SEARCH` (may read every file) and no other capability, no
  network, and a read-only file system.

This does not protect against bugs in sshd or the kernel.
