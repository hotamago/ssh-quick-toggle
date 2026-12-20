// Runtime test of SystemdSshController's start/stop/cancel and signal paths, run by gjs against the user's own
// systemd manager on the session bus with throwaway units in $XDG_RUNTIME_DIR/systemd/user. It never touches the
// system bus or sshd. Run: npm run test:systemd (builds dist/ first).
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import System from 'system';

import {SystemdSshController} from '../dist/lib/systemd.js';

const PREFIX = 'sqt-test-';
const UNIT_DIR = GLib.build_filenamev([GLib.get_user_runtime_dir(), 'systemd', 'user']);
const UNITS = {
    ok: '[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n',
    fail: '[Service]\nType=oneshot\nExecStart=/usr/bin/false\n',
    slowdep: '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/sleep 2\n',
    queued: `[Unit]\nRequires=${PREFIX}slowdep.service\nAfter=${PREFIX}slowdep.service\n` +
        '[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n',
    slowstart: '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/sleep 5\n',
};
const unit = name => `${PREFIX}${name}.service`;
const results = [];
let failed = false;

function check(name, ok, detail = '') {
    results.push(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ` ${detail}` : ''}`);
    if (!ok)
        failed = true;
}

const sleep = ms => new Promise(resolve => GLib.timeout_add(GLib.PRIORITY_DEFAULT, ms, () => {
    resolve();
    return GLib.SOURCE_REMOVE;
}));

function systemctl(...args) {
    return new Promise((resolve, reject) => {
        const proc = Gio.Subprocess.new(['systemctl', '--user', ...args],
            Gio.SubprocessFlags.STDOUT_SILENCE | Gio.SubprocessFlags.STDERR_SILENCE);
        proc.wait_check_async(null, (_p, res) => {
            try {
                proc.wait_check_finish(res);
                resolve();
            } catch (e) {
                reject(e);
            }
        });
    });
}

async function outcome(promise) {
    const t0 = GLib.get_monotonic_time();
    try {
        await promise;
        return {ok: true, ms: Math.round((GLib.get_monotonic_time() - t0) / 1000)};
    } catch (e) {
        return {ok: false, error: e, message: String(e?.message ?? e), ms: Math.round((GLib.get_monotonic_time() - t0) / 1000)};
    }
}

function controller(name, onChange = () => {}) {
    return new SystemdSshController(onChange, {bus: Gio.DBus.session, unitCandidates: [unit(name)], avahiUnit: `${PREFIX}none.service`});
}

async function main() {
    GLib.mkdir_with_parents(UNIT_DIR, 0o700);
    for (const [name, text] of Object.entries(UNITS))
        GLib.file_set_contents(GLib.build_filenamev([UNIT_DIR, unit(name)]), text);
    await systemctl('daemon-reload');

    // Start and stop a plain service.
    let c = controller('ok');
    await c.init();
    let state = await c.getState();
    check('ok: discovered, inactive', state.installed && !state.active, JSON.stringify({installed: state.installed, active: state.active}));
    let r = await outcome(c.start());
    check('ok: start resolves', r.ok, r.message ?? `${r.ms} ms`);
    state = await c.getState();
    check('ok: active after start', state.active);
    r = await outcome(c.stop({disconnectSessions: false}));
    check('ok: stop resolves', r.ok, r.message ?? `${r.ms} ms`);
    state = await c.getState();
    check('ok: inactive after stop', !state.active);
    c.destroy();

    // A start job that fails.
    c = controller('fail');
    await c.init();
    r = await outcome(c.start());
    check('fail: start rejects with the job result', !r.ok && /failed/.test(r.message), r.message ?? 'resolved');
    c.destroy();

    // A start job queued behind a 2 s dependency: the unit stays inactive while it waits, which is not a failure.
    c = controller('queued');
    await c.init();
    r = await outcome(c.start());
    check('queued: start waits for its dependency and resolves', r.ok && r.ms >= 1500, r.message ?? `${r.ms} ms`);
    c.destroy();

    // Cancelling while the job runs rejects at once with CANCELLED.
    c = controller('slowstart');
    await c.init();
    const cancellable = new Gio.Cancellable();
    const pending = outcome(c.start(cancellable));
    await sleep(400);
    cancellable.cancel();
    r = await pending;
    const cancelled = r.error instanceof GLib.Error && r.error.matches(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED);
    check('cancel: start rejects with CANCELLED quickly', !r.ok && cancelled && r.ms < 1500, `${r.message} ${r.ms} ms`);
    c.destroy();

    // A state change made outside the controller reaches onChange through systemd signals, with nothing polling.
    let changes = 0;
    c = controller('ok', () => changes++);
    await c.init();
    await systemctl('start', unit('ok'));
    for (let i = 0; i < 30 && changes === 0; i++)
        await sleep(100);
    check('signal: external start calls onChange', changes > 0, `changes=${changes}`);
    const before = changes;
    await systemctl('stop', unit('ok'));
    for (let i = 0; i < 30 && changes === before; i++)
        await sleep(100);
    check('signal: external stop calls onChange', changes > before, `changes=${changes}`);
    c.destroy();
}

async function cleanup() {
    for (const name of Object.keys(UNITS)) {
        try {
            await systemctl('stop', unit(name));
        } catch {}
        try {
            await systemctl('reset-failed', unit(name));
        } catch {}
        GLib.unlink(GLib.build_filenamev([UNIT_DIR, unit(name)]));
    }
    await systemctl('daemon-reload');
}

const loop = new GLib.MainLoop(null, false);
main()
    .catch(e => check('test error', false, `${e}\n${e?.stack ?? ''}`))
    .finally(() => cleanup().catch(e => check('cleanup', false, String(e))).finally(() => loop.quit()));
loop.run();
print(results.join('\n'));
print(failed ? 'SOME CHECKS FAILED' : 'ALL CHECKS PASSED');
System.exit(failed ? 1 : 0);
