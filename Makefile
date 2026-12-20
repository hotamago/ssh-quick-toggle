UUID = ssh-quick-toggle@hotamago.github.io
SHELL_EXT_DIR = $(HOME)/.local/share/gnome-shell/extensions/$(UUID)

.PHONY: install install-system uninstall pack check test clean

install:
	./scripts/install.sh

install-system:
	./scripts/install.sh --system

uninstall:
	./scripts/install.sh --uninstall

pack:
	./scripts/pack.sh

check:
	npm run check
	node --check scripts/compile-mo.mjs
	bash -n scripts/install.sh scripts/pack.sh
	glib-compile-schemas --strict --dry-run data/schemas

test: check
	npm test

clean:
	rm -rf dist $(UUID).shell-extension.zip
