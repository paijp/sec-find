# sec-find. Run as root on the host to be searched.
# There are no defaults for the account, the URL and the address, on purpose.
EXEC := /usr/local/libexec
UNIT := /etc/systemd/system
CONF := /etc/sec-find.conf
.DEFAULT_GOAL := help
.PHONY: help test

help:
	@echo "make ACCOUNT.install URL=https://... FROM=address [KEY='ssh-ed25519 ...']"
	@echo "                        NFT='inet TABLE CHAIN' also allows DNS and https there"
	@echo "                        without URL and FROM, an existing setup is updated"
	@echo "make ACCOUNT.uninstall"
	@echo "make test               runs without touching the host"

%.install:
	@bash install.sh install "$*" "$(URL)" "$(FROM)" "$(KEY)" "$(NFT)"
%.uninstall:
	@bash install.sh uninstall "$*"
test:
	@python3 -I tests/test.py
