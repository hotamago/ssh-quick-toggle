// Test-only probe for a private headless GNOME Shell (tools/headless-test.sh). It inspects SSH Quick Toggle without
// ever clicking the toggle: the system bus is the real one, so a click would start or stop the machine's sshd.
// Results go to $PROBE_OUT/probe.txt, one "ok|FAIL name detail" line per check.
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';

const UUID = 'ssh-quick-toggle@hotamago.github.io';
const OUT = GLib.getenv('PROBE_OUT');
const wait = ms => new Promise(r => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => { r(); return GLib.SOURCE_REMOVE; }));

function texts(actor, out = []) {
    if (actor instanceof St.Label && actor.visible && actor.text)
        out.push(actor.text);
    for (const child of actor.get_children())
        texts(child, out);
    return out;
}

// The only sign of a destroyed actor that GJS gives without logging a warning.
const isDisposed = object => /^\[object \((DISPOSED|FINALIZED)\)/.test(GObject.Object.prototype.toString.call(object));

export default class Probe extends Extension {
    enable() {
        // Disabling SSH Quick Toggle makes the shell disable and re-enable every extension enabled after it, this
        // probe included. The shell keeps this object, so one run survives that and no second run starts.
        if (this._started)
            return;
        this._started = true;
        (async () => {
            const lines = [];
            const check = (name, ok, detail = '') => lines.push(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ` ${detail}` : ''}`);
            try {
                await wait(3000);
                if (Main.overview.visible) { Main.overview.hide(); await wait(800); }
                const ext = Main.extensionManager.lookup(UUID);
                check('extension enabled', ext?.state === 1, `state=${ext?.state} error=${ext?.error ?? ''}`);
                const ind = ext?.stateObj?._indicator;
                const toggle = ind?._toggle;
                check('indicator and toggle exist', Boolean(ind && toggle));
                const active = Boolean(ind?._state?.active);
                check('state collected', ind?._state !== undefined && ind?._state !== null, `active=${active}`);
                check('toggle mirrors state', toggle?.checked === active, `checked=${toggle?.checked}`);
                check('no poll while the menu is closed', !ind._pollTimer, `pollTimer=${ind._pollTimer}`);

                Main.panel.statusArea.quickSettings.menu.open(false);
                await wait(500);
                toggle.menu.open(false);
                await wait(2000);
                const shown = texts(toggle.menu.box);
                check('poll runs while the menu is open', Boolean(ind._pollTimer), `pollTimer=${ind._pollTimer}`);
                check('menu has rows', shown.length > 0, JSON.stringify(shown.slice(0, 12)));
                if (active)
                    check('menu shows an ssh command', shown.some(t => /^ssh /.test(t)), '');
                toggle.menu.close(false);
                Main.panel.statusArea.quickSettings.menu.close(false);
                await wait(6500);
                check('poll stops when the menu closes', !ind._pollTimer, `pollTimer=${ind._pollTimer}`);

                for (let i = 0; i < 3; i++) {
                    Main.extensionManager.disableExtension(UUID);
                    await wait(300);
                    Main.extensionManager.enableExtension(UUID);
                    await wait(700);
                }
                const again = Main.extensionManager.lookup(UUID);
                check('survives disable/enable x3', again?.state === 1, `state=${again?.state} error=${again?.error ?? ''}`);
                // Disable with the menu open, as a screen lock can, and look for menus left in the Quick Settings overlay.
                const overlayMenus = () => Main.panel.statusArea.quickSettings.menu._overlay.get_children().length;
                const lastToggle = again.stateObj._indicator._toggle;
                const lastMenu = lastToggle.menu.actor;
                Main.panel.statusArea.quickSettings.menu.open(false);
                await wait(300);
                lastToggle.menu.open(false);
                await wait(1500);
                const before = overlayMenus();
                Main.extensionManager.disableExtension(UUID);
                await wait(500);
                check('disable destroys the toggle menu', overlayMenus() === before - 1, `overlay ${before} > ${overlayMenus()}`);
                check('the menu actor is gone', isDisposed(lastMenu));
                const leftovers = Main.panel.statusArea.quickSettings._indicators.get_children()
                    .filter(c => c.constructor?.name?.includes('Ssh'));
                check('disable removes the indicator', leftovers.length === 0, `left=${leftovers.length}`);
            } catch (e) {
                lines.push(`FAIL probe error: ${e}\n${e.stack}`);
            }
            GLib.file_set_contents(`${OUT}/probe.txt`, `${lines.join('\n')}\n`);
        })();
    }

    disable() {}
}
