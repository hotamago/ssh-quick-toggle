import Gio from 'gi://Gio';
import Adw from 'gi://Adw';

import {ExtensionPreferences, gettext as _} from 'resource:///org/gnome/Shell/Extensions/js/extensions/prefs.js';

function bindSwitch(settings: Gio.Settings, key: string, title: string, subtitle: string): Adw.SwitchRow {
    const row = new Adw.SwitchRow({title, subtitle});
    settings.bind(key, row, 'active', Gio.SettingsBindFlags.DEFAULT);
    return row;
}

function bindSpin(settings: Gio.Settings, key: string, title: string, subtitle: string, min: number, max: number, step = 1): Adw.SpinRow {
    const row = Adw.SpinRow.new_with_range(min, max, step);
    row.title = title;
    row.subtitle = subtitle;
    settings.bind(key, row, 'value', Gio.SettingsBindFlags.DEFAULT);
    return row;
}

export default class SshQuickTogglePreferences extends ExtensionPreferences {
    override async fillPreferencesWindow(window: Adw.PreferencesWindow): Promise<void> {
        const settings = this.getSettings();
        // Keep Gio.Settings alive as long as the preferences window stays open.
        const holder = window as unknown as {_settings: Gio.Settings};
        holder._settings = settings;

        const page = new Adw.PreferencesPage({
            title: _('General'),
            icon_name: 'network-server-symbolic',
        });

        const behaviorGroup = new Adw.PreferencesGroup({
            title: _('Behavior'),
        });
        behaviorGroup.add(bindSwitch(
            settings,
            'disconnect-sessions-on-stop',
            _('Disconnect active sessions on stop'),
            _('Terminate open remote SSH sessions via logind when stopping the server'),
        ));
        behaviorGroup.add(bindSwitch(
            settings,
            'show-panel-indicator',
            _('Show top-bar indicator'),
            _('Display an icon in the system panel while SSH is running'),
        ));
        behaviorGroup.add(bindSwitch(
            settings,
            'show-notifications',
            _('Show desktop notifications'),
            _('Notify when enabling SSH or copying connection commands'),
        ));
        behaviorGroup.add(bindSpin(
            settings,
            'poll-interval',
            _('Refresh interval (seconds)'),
            _('How often to check network addresses and active sessions while the SSH menu is open'),
            2,
            60,
        ));
        page.add(behaviorGroup);

        const detailsGroup = new Adw.PreferencesGroup({
            title: _('Connection Details'),
        });
        detailsGroup.add(bindSwitch(
            settings,
            'show-fingerprint',
            _('Show host key fingerprint'),
            _('Display the SHA-256 server fingerprint in the Quick Settings menu'),
        ));
        detailsGroup.add(bindSwitch(
            settings,
            'show-mdns',
            _('Show mDNS command'),
            _('Include hostname.local when Avahi mDNS is active'),
        ));
        detailsGroup.add(bindSwitch(
            settings,
            'show-ipv6',
            _('Show IPv6 addresses'),
            _('Include global IPv6 addresses alongside IPv4 commands'),
        ));
        page.add(detailsGroup);

        const overridesGroup = new Adw.PreferencesGroup({
            title: _('Overrides'),
            description: _('Leave Port at 0 and Username blank to auto-detect values from the system.'),
        });
        overridesGroup.add(bindSpin(
            settings,
            'port-override',
            _('Port override'),
            _('Custom TCP port shown in generated ssh commands (0 = auto-detect)'),
            0,
            65535,
        ));

        const usernameRow = new Adw.EntryRow({
            title: _('Username override'),
        });
        settings.bind('username-override', usernameRow, 'text', Gio.SettingsBindFlags.DEFAULT);
        overridesGroup.add(usernameRow);
        page.add(overridesGroup);

        window.add(page);
    }
}
