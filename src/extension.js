import GObject from 'gi://GObject';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Pango from 'gi://Pango';

import {Extension, gettext as _, ngettext} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

import {
    MAX_VISIBLE_COMMANDS,
    MAX_VISIBLE_PEERS,
    isAuthCancelledError,
    splitOverflow,
    summarizePeers,
} from './lib/parsers.js';
import {AddressReader, collectSshStatus} from './lib/system.js';
import {SystemdSshController} from './lib/systemd.js';

const SETTING_REFRESH_KEYS = [
    'show-fingerprint',
    'show-mdns',
    'show-ipv6',
    'port-override',
    'username-override',
];

function createVerticalBox() {
    const box = new St.BoxLayout({x_expand: true});
    if ('orientation' in box)
        box.orientation = Clutter.Orientation.VERTICAL;
    else
        box.vertical = true;
    return box;
}

function infoItem(text, styleClass = null) {
    const item = new PopupMenu.PopupMenuItem(text, {reactive: false, can_focus: false});
    if (styleClass)
        item.label.add_style_class_name(styleClass);
    return item;
}

// One connected host per row, packed tighter than regular items so a long list stays short.
function peerItem(text) {
    const item = infoItem(text, 'ssh-quick-toggle-peer');
    item.add_style_class_name('ssh-quick-toggle-peer-row');
    return item;
}

function copyItem(text, caption, {fingerprint = false, onCopy = null} = {}) {
    const item = new PopupMenu.PopupBaseMenuItem();
    const box = createVerticalBox();

    box.add_child(new St.Label({
        text: caption,
        style_class: 'ssh-quick-toggle-caption',
    }));

    const valueLabel = new St.Label({
        text,
        style_class: fingerprint ? 'ssh-quick-toggle-fingerprint' : 'ssh-quick-toggle-cmd',
    });
    if (fingerprint)
        valueLabel.clutter_text.ellipsize = Pango.EllipsizeMode.END;
    box.add_child(valueLabel);

    item.add_child(box);
    item.add_child(new St.Icon({
        icon_name: 'edit-copy-symbolic',
        style_class: 'popup-menu-icon',
    }));
    item.connect('activate', () => {
        St.Clipboard.get_default().set_text(St.ClipboardType.CLIPBOARD, text);
        onCopy?.(text);
    });
    return item;
}

const SshToggle = GObject.registerClass(
class SshToggle extends QuickMenuToggle {
    _init(owner, gicon) {
        super._init({
            title: _('SSH'),
            subtitle: _('Off'),
            gicon,
            toggleMode: false,
        });
        this._owner = owner;
        this.menu.setHeader(gicon, _('SSH Server'), _('Allow remote connections via SSH'));
        this.section = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this.section);
        this.connect('clicked', () => this._owner.onToggleClicked());
    }
});

const SshIndicator = GObject.registerClass(
class SshIndicator extends SystemIndicator {
    _init(ext) {
        super._init();
        this._ext = ext;
        this._settings = ext.getSettings();
        this._cancellable = new Gio.Cancellable();

        const gicon = Gio.icon_new_for_string(`${ext.path}/icons/ssh-quick-toggle-symbolic.svg`);
        this._indicator = this._addIndicator();
        this._indicator.gicon = gicon;
        this._indicator.visible = false;

        this._toggle = new SshToggle(this, gicon);
        this.quickSettingsItems.push(this._toggle);

        this._state = null;
        this._stateKey = '';
        this._busy = false;
        this._refreshing = false;
        this._refreshQueued = false;
        this._destroyed = false;
        this._pollTimer = 0;
        this._settingsSignalIds = [];

        this._systemd = new SystemdSshController(() => this.refresh());
        this._addressReader = new AddressReader();

        // Folded groups ("N more addresses") the user has opened, by key, so a menu
        // rebuild while the menu is up keeps them open. Cleared once the menu has
        // closed, so the menu always opens compact.
        this._expanded = new Set();
        this._expanders = new Map();

        this._toggle.menu.connect('open-state-changed', (_menu, open) => {
            if (open) {
                this._addressReader.invalidate();
                this.refresh();
            }
        });
        this._toggle.menu.connect('menu-closed', () => {
            this._expanded.clear();
            for (const expander of this._expanders.values())
                expander.menu.close(false);
        });

        this._networkMonitor = Gio.NetworkMonitor.get_default();
        this._networkChangedId = this._networkMonitor.connect('network-changed', () => {
            this._addressReader.invalidate();
            this.refresh();
        });

        for (const key of SETTING_REFRESH_KEYS) {
            this._settingsSignalIds.push(
                this._settings.connect(`changed::${key}`, () => {
                    this._stateKey = '';
                    this.refresh();
                }),
            );
        }
        this._settingsSignalIds.push(
            this._settings.connect('changed::show-panel-indicator', () => {
                this._syncIndicatorVisibility();
            }),
        );
        this._settingsSignalIds.push(
            this._settings.connect('changed::poll-interval', () => {
                if (this._state?.active)
                    this._setPollingEnabled(true, true);
            }),
        );

        this.connect('destroy', () => this._onDestroy());

        this._systemd.init(this._cancellable)
            .catch(e => {
                if (!e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                    console.warn(`[ssh-quick-toggle] init: ${e.message}`);
            })
            .finally(() => {
                if (!this._destroyed)
                    this.refresh();
            });
    }

    _onDestroy() {
        this._destroyed = true;
        this._cancellable.cancel();
        this._setPollingEnabled(false);
        if (this._networkChangedId) {
            this._networkMonitor.disconnect(this._networkChangedId);
            this._networkChangedId = 0;
        }
        for (const id of this._settingsSignalIds)
            this._settings.disconnect(id);
        this._settingsSignalIds = [];
        this._systemd.destroy();
    }

    _setPollingEnabled(enabled, reset = false) {
        if ((!enabled || reset) && this._pollTimer) {
            GLib.source_remove(this._pollTimer);
            this._pollTimer = 0;
        }
        if (enabled && !this._pollTimer && !this._destroyed) {
            const interval = Math.max(2, this._settings.get_int('poll-interval'));
            this._pollTimer = GLib.timeout_add_seconds(GLib.PRIORITY_LOW, interval, () => {
                this.refresh();
                return GLib.SOURCE_CONTINUE;
            });
        }
    }

    _syncIndicatorVisibility() {
        const showIcon = this._settings.get_boolean('show-panel-indicator');
        this._indicator.visible = Boolean(this._state?.active) && showIcon;
    }

    _notify(title, body) {
        if (this._settings.get_boolean('show-notifications'))
            Main.notify(title, body);
    }

    async refresh() {
        if (this._destroyed)
            return;
        if (this._refreshing) {
            this._refreshQueued = true;
            return;
        }

        this._refreshing = true;
        try {
            const st = await collectSshStatus(
                this._systemd,
                this._settings,
                _('mDNS (local network)'),
                this._addressReader,
                this._cancellable,
            );
            if (!this._destroyed)
                this._apply(st);
        } catch (e) {
            if (!e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                console.warn(`[ssh-quick-toggle] refresh: ${e.message}`);
        } finally {
            this._refreshing = false;
            if (this._refreshQueued && !this._destroyed) {
                this._refreshQueued = false;
                this.refresh();
            }
        }
    }

    async onToggleClicked() {
        if (this._busy || this._destroyed)
            return;
        if (this._state && !this._state.installed) {
            this._toggle.menu.open(true);
            return;
        }

        this._busy = true;
        const turnOn = !this._state?.active;
        this._toggle.subtitle = turnOn ? _('Starting…') : _('Stopping…');

        try {
            if (turnOn) {
                await this._systemd.start(this._cancellable);
            } else {
                const disconnectSessions = this._settings.get_boolean('disconnect-sessions-on-stop');
                await this._systemd.stop({disconnectSessions}, this._cancellable);
            }
        } catch (e) {
            if (!e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED) && !isAuthCancelledError(e)) {
                Main.notifyError(
                    _('SSH Quick Toggle'),
                    e.message || _('Failed to change SSH server state.'),
                );
            }
        }

        if (this._destroyed)
            return;
        this._busy = false;
        this._stateKey = '';
        await this.refresh();

        if (turnOn && this._state?.active) {
            const firstCmd = this._state.commands[0];
            this._notify(
                _('SSH server enabled'),
                firstCmd
                    ? _('%s\nPassword: login password of %s').format(firstCmd.cmd, this._state.user)
                    : _('No network IP address detected yet.'),
            );
        }
    }

    _apply(st) {
        // While SSH is off nothing reads addresses; drop the cache so the first
        // status after SSH starts shows fresh ones.
        if (!st.active)
            this._addressReader.invalidate();
        this._state = st;
        this._syncIndicatorVisibility();
        this._toggle.checked = st.active;
        this._setPollingEnabled(st.active);

        const peerSummary = summarizePeers(st.peers);
        if (!this._busy) {
            if (!st.installed) {
                this._toggle.subtitle = _('Not installed');
            } else if (!st.active) {
                this._toggle.subtitle = _('Off');
            } else if (peerSummary.total > 0) {
                this._toggle.subtitle = ngettext(
                    '%d active session',
                    '%d active sessions',
                    peerSummary.total,
                ).format(peerSummary.total);
            } else {
                this._toggle.subtitle = st.addresses[0]?.ip ?? _('No network IP');
            }
        }

        // Rebuild menu only when state actually changes to prevent hover flicker.
        const key = JSON.stringify(st);
        if (key === this._stateKey)
            return;
        this._stateKey = key;

        const sec = this._toggle.section;
        // Clear active hover state before removing children to avoid "already disposed" warnings.
        const folded = [...this._expanders.values()].flatMap(e => e.menu._getMenuItems());
        for (const item of [...sec._getMenuItems(), ...folded]) {
            if (item.active)
                item.active = false;
        }
        // Close open expanders first: the toggle menu keeps a reference to its open
        // submenu and would later try to close it after it has been destroyed.
        const reopen = new Set(this._expanded);
        for (const expander of this._expanders.values())
            expander.menu.close(false);
        this._expanders.clear();
        this._expanded = reopen;
        sec.removeAll();

        if (!st.installed) {
            sec.addMenuItem(infoItem(_('OpenSSH server is not installed.')));
            sec.addMenuItem(infoItem(_('Install openssh-server (Ubuntu/Debian/Fedora) or openssh (Arch).')));
        } else if (!st.active) {
            sec.addMenuItem(infoItem(_('SSH server is currently off.')));
            sec.addMenuItem(infoItem(_('Turn on to accept incoming SSH connections.')));
        } else {
            if (st.commands.length === 0)
                sec.addMenuItem(infoItem(_('No network IP address — check your connection.')));

            const onCopy = text => this._notify(_('Copied'), text);
            const commands = splitOverflow(st.commands, MAX_VISIBLE_COMMANDS);
            for (const c of commands.visible)
                sec.addMenuItem(copyItem(c.cmd, c.label, {onCopy}));
            this._addExpander(sec, 'commands', ngettext(
                '%d more address',
                '%d more addresses',
                commands.hidden.length,
            ).format(commands.hidden.length), commands.hidden.map(c => copyItem(c.cmd, c.label, {onCopy})));

            sec.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

            const accountText = st.port !== 22
                ? _('Account: %s · Port %d').format(st.user, st.port)
                : _('Account: %s').format(st.user);
            sec.addMenuItem(infoItem(accountText));

            if (st.fingerprint) {
                sec.addMenuItem(copyItem(
                    st.fingerprint,
                    _('Host key (compare on client prompt)'),
                    {fingerprint: true, onCopy},
                ));
            }

            if (peerSummary.total > 0) {
                sec.addMenuItem(infoItem(ngettext(
                    '%d active session',
                    '%d active sessions',
                    peerSummary.total,
                ).format(peerSummary.total), 'ssh-quick-toggle-caption'));
                const peers = splitOverflow(peerSummary.displayList, MAX_VISIBLE_PEERS);
                for (const text of peers.visible)
                    sec.addMenuItem(peerItem(text));
                this._addExpander(sec, 'peers', ngettext(
                    '%d more host',
                    '%d more hosts',
                    peers.hidden.length,
                ).format(peers.hidden.length), peers.hidden.map(peerItem));
            } else {
                sec.addMenuItem(infoItem(_('No active sessions')));
            }
        }

        sec.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        const settingsItem = new PopupMenu.PopupMenuItem(_('Settings…'));
        settingsItem.connect('activate', () => {
            Main.panel.statusArea.quickSettings?.menu?.close();
            this._ext.openPreferences();
        });
        sec.addMenuItem(settingsItem);

        for (const [key, expander] of this._expanders) {
            if (this._expanded.has(key))
                expander.menu.open(false);
        }
    }

    // Folds rows past the visible limit behind a "N more …" row that expands in place.
    _addExpander(section, key, title, items) {
        if (items.length === 0)
            return;
        const expander = new PopupMenu.PopupSubMenuMenuItem(title);
        for (const item of items)
            expander.menu.addMenuItem(item);
        expander.menu.connect('open-state-changed', (_menu, open) => {
            if (open)
                this._expanded.add(key);
            else
                this._expanded.delete(key);
        });
        section.addMenuItem(expander);
        this._expanders.set(key, expander);
    }
});

export default class SshQuickToggleExtension extends Extension {
    enable() {
        this._indicator = new SshIndicator(this);
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        this._indicator.quickSettingsItems.forEach(item => item.destroy());
        this._indicator.destroy();
        this._indicator = null;
    }
}
