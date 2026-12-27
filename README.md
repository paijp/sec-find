# sec-find

Answers "is this software on that server?" over ssh, so that an automated
caller (such as an AI agent) can check a host and its podman containers without
getting a root shell.

**Status: a prototype. `make test` passes, and it has been tried on one Rocky
Linux 10 (SELinux permissive) and one Debian 13 server.**

## What the caller can do

| `do` | Answer |
|---|---|
| `status` | kernel, boot time, loaded and blocked modules, services, containers |
| `packages` | name and version of rpm, dpkg and apk packages, per container |
| `find` | **counts only**: files matching `name`, `path` (globs) and `text` (Python regular expression), per container |

The caller cannot run commands, change files or read their contents.

## How a request is approved

Two servers are needed besides the one that is searched, and neither should be
able to log in to the other:

- the **approval page**, a static file on an https server
- the **caller**, which holds the ssh key

1. Write the SHA-256 of the request to the approval page.
2. Within 5 minutes, send the request over ssh.
3. The searched host fetches the page. It searches only if the hash is there.

| What an attacker has | What they can do |
|---|---|
| the ssh key | repeat a request approved in the last 5 minutes |
| the approval page | nothing |
| both | ask anything: see package versions, and guess file contents bit by bit from the counts |

Refused requests are logged, and their number is shown with the next approved one.

## Install

On each host to be searched, as root, in a directory that only root can write:

```
make ACCOUNT.install URL=https://www.example.com/PATH FROM=192.0.2.1
```

`ACCOUNT` is a new account name of your choice, `URL` the approval page and
`FROM` the address of the caller. They are kept in `/etc`, not here. Then put
the caller's public key in `/home/ACCOUNT/.ssh/authorized_keys`, where a line is
prepared, or give it as `KEY='ssh-ed25519 ...'`.

To update, check out the version you have reviewed and run `make ACCOUNT.install`.
To remove everything, `make ACCOUNT.uninstall`.

If the host filters outgoing traffic, allow the account DNS and https.

## Use

```
r='{"nonce":"'$(openssl rand -hex 16)'","do":"find","name":"*.php","text":"adminer\\.org"}'
printf %s "$r" | sha256sum | cut -d' ' -f1      # write this to the approval page
printf %s "$r" | ssh -T ACCOUNT@host
```

Optional: `"place"` (`HOST` or a container name), `"ignorecase": true`.

An answer is complete only if it ends with `# END`. `UNKNOWN`, `unreadable` and
`too_big` mean "could not check", not "not there".

## What it does not see

- Containers of ordinary users are searched as plain files and counted under
  `HOST`; `packages` does not list them. The same goes for volumes and Docker.
- `not-mounted` containers (stopped ones, and the helper container of a pod) are
  read layer by layer, so some deleted files may be counted, and files under a renamed directory may be missed.
  Just after a boot, containers that have not started yet are shown this way.
- Files over 20 MB, contents of archives and databases, and network file systems.
- Images without a container.

## How it is confined

- **ssh side**: `restrict,from=,command=` in a key file that belongs to root.
  The program ignores `SSH_ORIGINAL_COMMAND`. This part may use the network.
- **search side**: a systemd service that is not root. It has
  `CAP_DAC_READ_SEARCH` (may read every file) and no other capability, no
  network, and a read-only file system.

This does not protect against bugs in sshd or the kernel.
