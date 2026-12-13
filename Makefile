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
	node --check src/extension.js src/prefs.js src/lib/parsers.js src/lib/system.js src/lib/systemd.js scripts/compile-mo.mjs tests/parsers.test.js
	bash -n scripts/install.sh scripts/pack.sh
	glib-compile-schemas --strict --dry-run src/schemas

test: check
	node --test tests/*.test.js

clean:
	rm -rf dist $(UUID).shell-extension.zip src/schemas/gschemas.compiled src/locale
