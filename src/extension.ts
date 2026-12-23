import GObject from 'gi://GObject';
import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Pango from 'gi://Pango';

import {Extension, gettext as _, ngettext} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {PopupAnimation} from 'resource:///org/gnome/shell/ui/boxpointer.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

import {
    MAX_VISIBLE_COMMANDS,
    MAX_VISIBLE_PEERS,
    buildStateKey,
    isAuthCancelledError,
    splitOverflow,
    summarizePeers,
} from './lib/parsers.ts';
import {AddressReader, SshDataCache, collectSshStatus, errorMessage, isCancelledError, type SshStatus} from './lib/system.ts';
import {SystemdSshController} from './lib/systemd.ts';

const SETTING_REFRESH_KEYS = [
    'show-fingerprint',
    'show-mdns',
    'show-ipv6',
    'port-override',
    'username-override',
];

// @girs/gnome-shell 50 does not export PopupBaseMenuItem even though GJS exposes it.
const popupMenuModule = PopupMenu as unknown as {
    PopupBaseMenuItem: new () => PopupMenu.PopupMenuItem;
};
const PopupBaseMenuItem = popupMenuModule.PopupBaseMenuItem;

interface CopyItemOptions {
    fingerprint?: boolean;
    onCopy?: ((text: string) => void) | null;
}

function createVerticalBox(): St.BoxLayout {
    const box = new St.BoxLayout({x_expand: true});
    if ('orientation' in box)
        box.orientation = Clutter.Orientation.VERTICAL;
    else // GNOME 46-47: St.BoxLayout has `vertical` instead; the GNOME 50 typings no longer declare it.
        (box as unknown as {vertical: boolean}).vertical = true;
    return box;
}

function infoItem(text: string, styleClass: string | null = null): PopupMenu.PopupMenuItem {
    const item = new PopupMenu.PopupMenuItem(text, {reactive: false, can_focus: false});
    if (styleClass)
        item.label.add_style_class_name(styleClass);
    return item;
}

// One connected host per row, packed tighter than regular items so a long list stays short.
function peerItem(text: string): PopupMenu.PopupMenuItem {
    const item = infoItem(text, 'ssh-quick-toggle-peer');
    item.add_style_class_name('ssh-quick-toggle-peer-row');
    return item;
}

function copyItem(
    text: string,
    caption: string,
    {fingerprint = false, onCopy = null}: CopyItemOptions = {},
): PopupMenu.PopupMenuBase.MenuItemType {
    const item = new PopupBaseMenuItem();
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

class SshToggle extends QuickMenuToggle {
    static {
        GObject.registerClass({GTypeName: 'SshQuickToggleToggle'}, this);
    }

    private readonly _owner: SshIndicator;
    readonly section: PopupMenu.PopupMenuSection;

    constructor(owner: SshIndicator, gicon: Gio.Icon) {
        super({
            title: _('SSH'),
            subtitle: _('Off'),
            gicon,
            toggleMode: false,
        });
        this._owner = owner;
        this.menu.setHeader(gicon, _('SSH Server'), _('Allow remote connections via SSH'));
        this.section = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this.section);
        this.connect('clicked', () => {
            this._owner.onToggleClicked().catch((e: unknown) => {
                console.warn(`[ssh-quick-toggle] toggle: ${errorMessage(e)}`);
            });
        });
        // Quick Settings moves the menu into its own overlay and never destroys it. Left there, it leaks the whole
        // extension on every screen lock.
        this.connect('destroy', () => {
            // GNOME Shell before 50.5 also holds on to a section and its parent menu through these signals.
            this.section.disconnectObject(this.menu);
            this.menu.disconnectObject(this.section);
            this.menu.destroy();
        });
    }
}

class SshIndicator extends SystemIndicator {
    static {
        GObject.registerClass({GTypeName: 'SshQuickToggleIndicator'}, this);
    }

    private readonly _ext: SshQuickToggleExtension;
    private readonly _settings: Gio.Settings;
    private readonly _cancellable: Gio.Cancellable;
    private readonly _indicator: St.Icon;
    private readonly _toggle: SshToggle;
    private _state: SshStatus | null = null;
    private _stateKey = '';
    private _busy = false;
    private _refreshPromise: Promise<void> | null = null;
    private _refreshQueued = false;
    private _destroyed = false;
    private _pollTimer = 0;
    private _menuDirty = false;
    private _settingsSignalIds: number[] = [];
    private readonly _systemd: SystemdSshController;
    private readonly _addressReader: AddressReader;
    private readonly _cache: SshDataCache;

    // Folded groups ("N more addresses") the user has opened, by key, so a menu
    // rebuild while the menu is up keeps them open. Cleared once the menu has
    // closed, so the menu always opens compact.
    private _expanded = new Set<string>();
    private readonly _expanders = new Map<string, PopupMenu.PopupSubMenuMenuItem>();
    // Every item added to the section or an expander, so hover state can be cleared
    // without the private _getMenuItems() API.
    private _allItems: PopupMenu.PopupMenuBase.MenuItemType[] = [];

    private readonly _networkMonitor: Gio.NetworkMonitor;
    private _networkChangedId = 0;
    private readonly _panelMenu: PopupMenu.PopupMenu | null;
    private _panelMenuOpenId = 0;

    constructor(ext: SshQuickToggleExtension) {
        super();
        this._ext = ext;
        this._settings = ext.getSettings();
        this._cancellable = new Gio.Cancellable();

        const gicon = Gio.icon_new_for_string(`${ext.path}/icons/ssh-quick-toggle-symbolic.svg`);
        this._indicator = this._addIndicator();
        this._indicator.gicon = gicon;
        this._indicator.visible = false;

        this._toggle = new SshToggle(this, gicon);
        this.quickSettingsItems.push(this._toggle);

        this._addressReader = new AddressReader();
        this._cache = new SshDataCache();
        this._systemd = new SystemdSshController(() => {
            // A unit state change can change the socket ports; the file monitors are off
            // while SSH is off, so drop the fingerprint too.
            this._cache.invalidatePorts();
            this._cache.invalidateFingerprint();
            this.refresh();
        });

        this._toggle.menu.connect('open-state-changed', (_menu, open) => {
            if (open) {
                this._addressReader.invalidate();
                if (this._menuDirty && this._state)
                    this._rebuildMenu(this._state, buildStateKey(this._state));
                this._systemd.refreshDiscovery(this._cancellable)
                    .catch((e: unknown) => {
                        if (!isCancelledError(e))
                            console.warn(`[ssh-quick-toggle] discovery: ${errorMessage(e)}`);
                    })
                    .finally(() => this.refresh());
            }
            this._updatePolling();
        });
        this._toggle.menu.connect('menu-closed', () => {
            this._expanded.clear();
            for (const expander of this._expanders.values())
                expander.menu.close(PopupAnimation.NONE);
        });

        // The toggle's subtitle (session count, first address) shows on the Quick Settings panel while the
        // submenu is closed and nothing polls: refresh once each time the panel opens.
        this._panelMenu = Main.panel.statusArea.quickSettings?.menu ?? null;
        if (this._panelMenu) {
            this._panelMenuOpenId = this._panelMenu.connect('open-state-changed', (_menu, open) => {
                if (open)
                    this.refresh();
            });
        }

        this._networkMonitor = Gio.NetworkMonitor.get_default();
        this._networkChangedId = this._networkMonitor.connect('network-changed', () => {
            this._addressReader.invalidate();
            this.refresh();
        });

        for (const key of SETTING_REFRESH_KEYS) {
            this._settingsSignalIds.push(
                this._settings.connect(`changed::${key}`, () => {
                    if (key === 'port-override')
                        this._cache.invalidatePorts();
                    else if (key === 'show-fingerprint')
                        this._cache.invalidateFingerprint();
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
                this._updatePolling(true);
            }),
        );

        this.connect('destroy', () => this._onDestroy());

        this._systemd.init(this._cancellable)
            .catch((e: unknown) => {
                if (!isCancelledError(e))
                    console.warn(`[ssh-quick-toggle] init: ${errorMessage(e)}`);
            })
            .finally(() => {
                if (!this._destroyed)
                    this.refresh();
            });
    }

    private _onDestroy(): void {
        this._destroyed = true;
        this._cancellable.cancel();
        this._updatePolling();
        if (this._networkChangedId) {
            this._networkMonitor.disconnect(this._networkChangedId);
            this._networkChangedId = 0;
        }
        if (this._panelMenuOpenId) {
            this._panelMenu?.disconnect(this._panelMenuOpenId);
            this._panelMenuOpenId = 0;
        }
        for (const id of this._settingsSignalIds)
            this._settings.disconnect(id);
        this._settingsSignalIds = [];
        this._cache.destroy();
        this._systemd.destroy();
        // Close without an animation while every item still exists: the handlers of the closing menu use them.
        this._toggle.menu.close(PopupAnimation.NONE);
        for (const item of this.quickSettingsItems)
            item.destroy();
    }

    // The poll only runs while the menu is open: a closed menu has no data that needs it.
    private _updatePolling(reset = false): void {
        if (reset && this._pollTimer) {
            GLib.source_remove(this._pollTimer);
            this._pollTimer = 0;
        }
        const enabled = !this._destroyed && this._toggle.menu.isOpen;
        if (!enabled) {
            if (this._pollTimer) {
                GLib.source_remove(this._pollTimer);
                this._pollTimer = 0;
            }
            return;
        }
        if (!this._pollTimer) {
            const interval = Math.max(2, this._settings.get_int('poll-interval'));
            this._pollTimer = GLib.timeout_add_seconds(GLib.PRIORITY_LOW, interval, () => {
                this.refresh();
                return GLib.SOURCE_CONTINUE;
            });
        }
    }

    private _syncIndicatorVisibility(): void {
        const showIcon = this._settings.get_boolean('show-panel-indicator');
        this._indicator.visible = Boolean(this._state?.active) && showIcon;
    }

    private _notify(title: string, body: string): void {
        if (this._settings.get_boolean('show-notifications'))
            Main.notify(title, body);
    }

    // Never rejects: callers from signals and timers can fire and forget. A call made while a
    // refresh is running queues one more pass and resolves with it, so `await refresh()` after
    // a toggle really sees the new state.
    refresh(): Promise<void> {
        if (this._destroyed)
            return Promise.resolve();
        if (this._refreshPromise) {
            this._refreshQueued = true;
            return this._refreshPromise;
        }
        this._refreshPromise = this._runRefresh();
        return this._refreshPromise;
    }

    private async _runRefresh(): Promise<void> {
        try {
            do {
                this._refreshQueued = false;
                try {
                    const st = await collectSshStatus(
                        this._systemd,
                        this._settings,
                        _('mDNS (local network)'),
                        this._addressReader,
                        this._cache,
                        this._cancellable,
                    );
                    if (!this._destroyed)
                        this._apply(st);
                } catch (e) {
                    if (!isCancelledError(e))
                        console.warn(`[ssh-quick-toggle] refresh: ${errorMessage(e)}`);
                }
            } while (this._refreshQueued && !this._destroyed);
        } finally {
            this._refreshPromise = null;
        }
    }

    async onToggleClicked(): Promise<void> {
        if (this._busy || this._destroyed)
            return;
        if (this._state && !this._state.installed) {
            this._toggle.menu.open(PopupAnimation.SLIDE);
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
            if (!isCancelledError(e) && !isAuthCancelledError(e)) {
                Main.notifyError(
                    _('SSH Quick Toggle'),
                    errorMessage(e) || _('Failed to change SSH server state.'),
                );
            }
        }

        if (this._destroyed)
            return;
        this._stateKey = '';
        await this.refresh();
        this._busy = false;
        if (this._destroyed)
            return;
        if (this._state)
            this._updateSubtitle(this._state);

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

    private _apply(st: SshStatus): void {
        // While SSH is off nothing reads addresses; drop the cache so the first
        // status after SSH starts shows fresh ones.
        if (!st.active)
            this._addressReader.invalidate();
        this._state = st;
        this._syncIndicatorVisibility();
        this._toggle.checked = st.active;
        this._cache.setMonitorsEnabled(st.active);

        if (!this._busy)
            this._updateSubtitle(st);

        // A closed menu is invisible: remember that it is stale and rebuild it on open.
        if (!this._toggle.menu.isOpen) {
            this._menuDirty = true;
            return;
        }

        // Rebuild menu only when state actually changes to prevent hover flicker.
        const key = buildStateKey(st);
        if (!this._menuDirty && key === this._stateKey)
            return;
        this._rebuildMenu(st, key);
    }

    private _updateSubtitle(st: SshStatus): void {
        if (!st.systemdAvailable) {
            this._toggle.subtitle = _('systemd unavailable');
        } else if (!st.installed) {
            this._toggle.subtitle = _('Not installed');
        } else if (!st.active) {
            this._toggle.subtitle = _('Off');
        } else if (st.peers.length > 0) {
            this._toggle.subtitle = ngettext(
                '%d active session',
                '%d active sessions',
                st.peers.length,
            ).format(st.peers.length);
        } else {
            this._toggle.subtitle = st.addresses[0]?.ip ?? _('No network IP');
        }
    }

    private _rebuildMenu(st: SshStatus, key: string): void {
        this._stateKey = key;
        this._menuDirty = false;

        const peerSummary = summarizePeers(st.peers);
        const sec = this._toggle.section;
        // Clear active hover state before removing children to avoid "already disposed" warnings.
        for (const item of this._allItems) {
            if ('active' in item && item.active)
                item.active = false;
        }
        this._allItems = [];
        // Close open expanders first: the toggle menu keeps a reference to its open
        // submenu and would later try to close it after it has been destroyed.
        const reopen = new Set(this._expanded);
        for (const expander of this._expanders.values())
            expander.menu.close(PopupAnimation.NONE);
        this._expanders.clear();
        this._expanded = reopen;
        sec.removeAll();

        const add = (item: PopupMenu.PopupMenuBase.MenuItemType): void => {
            sec.addMenuItem(item);
            this._allItems.push(item);
        };

        if (!st.systemdAvailable) {
            add(infoItem(_('systemd is not available on this system.')));
        } else if (!st.installed) {
            add(infoItem(_('OpenSSH server is not installed.')));
            add(infoItem(_('Install openssh-server (Ubuntu/Debian/Fedora) or openssh (Arch).')));
        } else if (!st.active) {
            add(infoItem(_('SSH server is currently off.')));
            add(infoItem(_('Turn on to accept incoming SSH connections.')));
        } else {
            if (st.commands.length === 0) {
                add(infoItem(st.ipMissing
                    ? _('The ip tool is missing — install iproute2 to detect network addresses.')
                    : _('No network IP address — check your connection.')));
            }

            const onCopy = (text: string): void => this._notify(_('Copied'), text);
            const commands = splitOverflow(st.commands, MAX_VISIBLE_COMMANDS);
            for (const c of commands.visible)
                add(copyItem(c.cmd, c.label, {onCopy}));
            this._addExpander(sec, 'commands', ngettext(
                '%d more address',
                '%d more addresses',
                commands.hidden.length,
            ).format(commands.hidden.length), commands.hidden.map(c => copyItem(c.cmd, c.label, {onCopy})));

            add(new PopupMenu.PopupSeparatorMenuItem());

            const accountText = st.port !== 22
                ? _('Account: %s · Port %d').format(st.user, st.port)
                : _('Account: %s').format(st.user);
            add(infoItem(accountText));

            if (st.fingerprint) {
                add(copyItem(
                    st.fingerprint,
                    _('Host key (compare on client prompt)'),
                    {fingerprint: true, onCopy},
                ));
            }

            if (peerSummary.total > 0) {
                add(infoItem(ngettext(
                    '%d active session',
                    '%d active sessions',
                    peerSummary.total,
                ).format(peerSummary.total), 'ssh-quick-toggle-caption'));
                const peers = splitOverflow(peerSummary.displayList, MAX_VISIBLE_PEERS);
                for (const text of peers.visible)
                    add(peerItem(text));
                this._addExpander(sec, 'peers', ngettext(
                    '%d more host',
                    '%d more hosts',
                    peers.hidden.length,
                ).format(peers.hidden.length), peers.hidden.map(peerItem));
            } else {
                add(infoItem(_('No active sessions')));
            }
        }

        add(new PopupMenu.PopupSeparatorMenuItem());
        const settingsItem = new PopupMenu.PopupMenuItem(_('Settings…'));
        settingsItem.connect('activate', () => {
            Main.panel.statusArea.quickSettings?.menu?.close();
            this._ext.openPreferences();
        });
        add(settingsItem);

        for (const [expanderKey, expander] of this._expanders) {
            if (this._expanded.has(expanderKey))
                expander.menu.open(PopupAnimation.NONE);
        }
    }

    // Folds rows past the visible limit behind a "N more …" row that expands in place.
    private _addExpander(section: PopupMenu.PopupMenuSection, key: string, title: string, items: PopupMenu.PopupMenuBase.MenuItemType[]): void {
        if (items.length === 0)
            return;
        const expander = new PopupMenu.PopupSubMenuMenuItem(title);
        for (const item of items) {
            expander.menu.addMenuItem(item);
            this._allItems.push(item);
        }
        expander.menu.connect('open-state-changed', (_menu, open) => {
            if (open)
                this._expanded.add(key);
            else
                this._expanded.delete(key);
        });
        section.addMenuItem(expander);
        // The same GNOME Shell bug as for the section: a submenu is never released.
        expander.connect('destroy', () => expander.menu.disconnectObject(section));
        this._allItems.push(expander);
        this._expanders.set(key, expander);
    }
}

export default class SshQuickToggleExtension extends Extension {
    private _indicator: SshIndicator | null = null;

    override enable(): void {
        this._indicator = new SshIndicator(this);
        Main.panel.statusArea.quickSettings!.addExternalIndicator(this._indicator);
    }

    override disable(): void {
        this._indicator?.destroy();
        this._indicator = null;
    }
}
