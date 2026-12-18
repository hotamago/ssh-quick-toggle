import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {isAuthCancelledError, parseSocketListenPorts, pickVariantDict} from './parsers.js';

const SYSTEMD_BUS = 'org.freedesktop.systemd1';
const SYSTEMD_PATH = '/org/freedesktop/systemd1';
const SYSTEMD_MANAGER_IFACE = 'org.freedesktop.systemd1.Manager';
const SYSTEMD_UNIT_IFACE = 'org.freedesktop.systemd1.Unit';
const SYSTEMD_SOCKET_IFACE = 'org.freedesktop.systemd1.Socket';

const LOGIN1_BUS = 'org.freedesktop.login1';
const LOGIN1_PATH = '/org/freedesktop/login1';
const LOGIN1_MANAGER_IFACE = 'org.freedesktop.login1.Manager';
const LOGIN1_SESSION_IFACE = 'org.freedesktop.login1.Session';

const DBUS_PROPS_IFACE = 'org.freedesktop.DBus.Properties';

const SSH_UNIT_CANDIDATES = ['ssh.service', 'sshd.service', 'ssh.socket', 'sshd.socket'];
const AVAHI_UNIT = 'avahi-daemon.service';

const QUERY_TIMEOUT_MS = 10000;
const INTERACTIVE_TIMEOUT_MS = 120000;
const JOB_POLL_INTERVAL_MS = 250;

function dbusCall(bus, busName, objectPath, ifaceName, methodName, parameters, replyType, flags, timeoutMs, cancellable) {
    return new Promise((resolve, reject) => {
        bus.call(
            busName,
            objectPath,
            ifaceName,
            methodName,
            parameters,
            replyType,
            flags,
            timeoutMs,
            cancellable,
            (conn, res) => {
                try {
                    resolve(conn.call_finish(res));
                } catch (e) {
                    reject(e);
                }
            },
        );
    });
}

function isUnitActiveState(activeState) {
    return activeState === 'active' || activeState === 'activating' || activeState === 'reloading';
}

/**
 * Controls OpenSSH systemd units and active login1 SSH sessions over D-Bus
 * using Polkit interactive authorization (zero pkexec or external root scripts).
 */
export class SystemdSshController {
    constructor(onChange) {
        this._bus = Gio.DBus.system;
        this._onChange = onChange;
        this._destroyed = false;
        this._subscribed = false;
        this._signalIds = [];
        this._debounceTimer = 0;

        this._units = new Map(); // canonical unit Id -> objectPath
        this._lastStates = new Map(); // objectPath -> last state seen in a signal
        this._avahiPath = null;
        this._discovered = false;
    }

    async init(cancellable = null) {
        try {
            await dbusCall(
                this._bus,
                SYSTEMD_BUS,
                SYSTEMD_PATH,
                SYSTEMD_MANAGER_IFACE,
                'Subscribe',
                null,
                null,
                Gio.DBusCallFlags.NONE,
                QUERY_TIMEOUT_MS,
                cancellable,
            );
            this._subscribed = true;
        } catch (e) {
            console.debug(`[ssh-quick-toggle] systemd Subscribe skipped: ${e.message}`);
        }

        await this._discoverUnits(cancellable);
    }

    async _discoverUnits(cancellable = null) {
        this._clearUnitSignals();
        this._units.clear();
        this._avahiPath = null;

        for (const candidate of SSH_UNIT_CANDIDATES) {
            try {
                const reply = await dbusCall(
                    this._bus,
                    SYSTEMD_BUS,
                    SYSTEMD_PATH,
                    SYSTEMD_MANAGER_IFACE,
                    'LoadUnit',
                    new GLib.Variant('(s)', [candidate]),
                    new GLib.VariantType('(o)'),
                    Gio.DBusCallFlags.NONE,
                    QUERY_TIMEOUT_MS,
                    cancellable,
                );
                const [unitPath] = reply.deepUnpack();
                const props = await this._getProps(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, ['LoadState', 'Id'], cancellable);
                if (props.LoadState === 'loaded' && typeof props.Id === 'string') {
                    if (!this._units.has(props.Id)) {
                        this._units.set(props.Id, unitPath);
                        this._watchUnitProperties(unitPath);
                    }
                }
            } catch (e) {
                if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                    throw e;
            }
        }

        try {
            const reply = await dbusCall(
                this._bus,
                SYSTEMD_BUS,
                SYSTEMD_PATH,
                SYSTEMD_MANAGER_IFACE,
                'LoadUnit',
                new GLib.Variant('(s)', [AVAHI_UNIT]),
                new GLib.VariantType('(o)'),
                Gio.DBusCallFlags.NONE,
                QUERY_TIMEOUT_MS,
                cancellable,
            );
            const [avahiPath] = reply.deepUnpack();
            const props = await this._getProps(SYSTEMD_BUS, avahiPath, SYSTEMD_UNIT_IFACE, ['LoadState'], cancellable);
            if (props.LoadState === 'loaded') {
                this._avahiPath = avahiPath;
                this._watchUnitProperties(avahiPath);
            }
        } catch (e) {
            if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                throw e;
        }

        this._discovered = true;
    }

    _watchUnitProperties(unitPath) {
        if (this._destroyed)
            return;
        const id = this._bus.signal_subscribe(
            SYSTEMD_BUS,
            DBUS_PROPS_IFACE,
            'PropertiesChanged',
            unitPath,
            SYSTEMD_UNIT_IFACE,
            Gio.DBusSignalFlags.NONE,
            (_conn, _sender, _path, _iface, _signal, params) => {
                const changed = params.get_child_value(1);
                const read = name => changed.lookup_value(name, null)?.unpack();
                const last = this._lastStates.get(unitPath) ?? {};
                const state = {
                    active: read('ActiveState') ?? last.active,
                    sub: read('SubState') ?? last.sub,
                    load: read('LoadState') ?? last.load,
                };
                // Reading a stopped, disabled unit (ssh.socket) makes systemd load and drop it, and each time it
                // announces the units related to it again with the same values. Refreshing on those would loop.
                if (state.active === last.active && state.sub === last.sub && state.load === last.load)
                    return;
                this._lastStates.set(unitPath, state);
                this._scheduleChange();
            },
        );
        this._signalIds.push(id);
    }

    _scheduleChange() {
        if (this._destroyed || this._debounceTimer)
            return;
        this._debounceTimer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 200, () => {
            this._debounceTimer = 0;
            if (!this._destroyed)
                this._onChange?.();
            return GLib.SOURCE_REMOVE;
        });
    }

    _clearUnitSignals() {
        for (const id of this._signalIds)
            this._bus.signal_unsubscribe(id);
        this._signalIds = [];
        this._lastStates.clear();
    }

    // GetAll, then unpack only `names` (see pickVariantDict: unpacking every property floods the log).
    async _getProps(busName, objectPath, ifaceName, names, cancellable = null) {
        const reply = await dbusCall(
            this._bus,
            busName,
            objectPath,
            DBUS_PROPS_IFACE,
            'GetAll',
            new GLib.Variant('(s)', [ifaceName]),
            new GLib.VariantType('(a{sv})'),
            Gio.DBusCallFlags.NONE,
            QUERY_TIMEOUT_MS,
            cancellable,
        );
        return pickVariantDict(reply.get_child_value(0), names);
    }

    async _getProp(busName, objectPath, ifaceName, propName, cancellable = null) {
        const reply = await dbusCall(
            this._bus,
            busName,
            objectPath,
            DBUS_PROPS_IFACE,
            'Get',
            new GLib.Variant('(ss)', [ifaceName, propName]),
            new GLib.VariantType('(v)'),
            Gio.DBusCallFlags.NONE,
            QUERY_TIMEOUT_MS,
            cancellable,
        );
        const [variant] = reply.recursiveUnpack();
        return variant;
    }

    async getState(cancellable = null) {
        if (!this._discovered || this._units.size === 0)
            await this._discoverUnits(cancellable);

        let serviceUnit = null;
        let socketUnit = null;
        const activeServices = [];
        const activeSockets = [];
        let socketPorts = [];

        for (const [id, unitPath] of this._units.entries()) {
            const isSocket = id.endsWith('.socket');
            if (isSocket && !socketUnit)
                socketUnit = id;
            else if (!isSocket && !serviceUnit)
                serviceUnit = id;

            try {
                const props = await this._getProps(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, ['ActiveState'], cancellable);
                if (isUnitActiveState(props.ActiveState)) {
                    if (isSocket) {
                        activeSockets.push(id);
                        try {
                            const listen = await this._getProp(SYSTEMD_BUS, unitPath, SYSTEMD_SOCKET_IFACE, 'Listen', cancellable);
                            const parsed = parseSocketListenPorts(listen);
                            if (parsed.length > 0)
                                socketPorts = parsed;
                        } catch {
                            // Ignore socket Listen query failure
                        }
                    } else {
                        activeServices.push(id);
                    }
                }
            } catch (e) {
                if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                    throw e;
            }
        }

        let mdnsActive = false;
        if (this._avahiPath) {
            try {
                const avahiProps = await this._getProps(SYSTEMD_BUS, this._avahiPath, SYSTEMD_UNIT_IFACE, ['ActiveState'], cancellable);
                mdnsActive = avahiProps.ActiveState === 'active';
            } catch {
                mdnsActive = false;
            }
        }

        const active = activeServices.length > 0 || activeSockets.length > 0;
        const installed = serviceUnit !== null || socketUnit !== null;

        return {
            installed,
            active,
            serviceUnit,
            socketUnit,
            // Stop socket units first so systemd does not re-spawn the service on new connections
            activeUnits: [...activeSockets, ...activeServices],
            socketPorts,
            mdnsActive,
        };
    }

    async _runUnitJob(methodName, unitName, cancellable = null) {
        let targetJobPath = null;
        let finished = false;
        const bufferedJobs = new Map();
        let subId = 0;
        let cancelId = 0;
        let pollId = 0;

        return await new Promise((resolve, reject) => {
            const cleanup = () => {
                finished = true;
                if (subId) {
                    this._bus.signal_unsubscribe(subId);
                    subId = 0;
                }
                if (cancelId && cancellable) {
                    cancellable.disconnect(cancelId);
                    cancelId = 0;
                }
                if (pollId) {
                    GLib.source_remove(pollId);
                    pollId = 0;
                }
            };

            const finishWithResult = result => {
                if (finished)
                    return;
                cleanup();
                if (result === 'done')
                    resolve();
                else if (result === 'canceled' || result === 'cancelled')
                    reject(new Error('Authorization cancelled'));
                else
                    reject(new Error(`${methodName} ${unitName}: ${result}`));
            };

            // Subscribe before triggering the job so fast JobRemoved signals are buffered safely.
            subId = this._bus.signal_subscribe(
                SYSTEMD_BUS,
                SYSTEMD_MANAGER_IFACE,
                'JobRemoved',
                SYSTEMD_PATH,
                null,
                Gio.DBusSignalFlags.NONE,
                (_conn, _sender, _path, _iface, _signal, params) => {
                    const [, jobPath, , result] = params.deepUnpack();
                    if (targetJobPath && jobPath === targetJobPath)
                        finishWithResult(result);
                    else
                        bufferedJobs.set(jobPath, result);
                },
            );

            if (cancellable) {
                cancelId = cancellable.connect(() => {
                    if (finished)
                        return;
                    cleanup();
                    reject(new GLib.Error(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED, 'Cancelled'));
                });
            }

            dbusCall(
                this._bus,
                SYSTEMD_BUS,
                SYSTEMD_PATH,
                SYSTEMD_MANAGER_IFACE,
                methodName,
                new GLib.Variant('(ss)', [unitName, 'replace']),
                new GLib.VariantType('(o)'),
                Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION,
                INTERACTIVE_TIMEOUT_MS,
                cancellable,
            ).then(reply => {
                if (finished)
                    return;
                const [jobPath] = reply.deepUnpack();
                targetJobPath = jobPath;
                if (bufferedJobs.has(jobPath)) {
                    finishWithResult(bufferedJobs.get(jobPath));
                    return;
                }

                // Guard against missed signals: poll job presence until JobRemoved or unit settles.
                const desiredActive = methodName === 'StartUnit';
                const unitPath = this._units.get(unitName);
                pollId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, JOB_POLL_INTERVAL_MS, () => {
                    if (finished || !unitPath)
                        return GLib.SOURCE_REMOVE;
                    this._getProps(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, ['ActiveState'], cancellable).then(props => {
                        if (finished)
                            return;
                        const active = isUnitActiveState(props.ActiveState);
                        if (active === desiredActive && props.ActiveState !== 'activating' && props.ActiveState !== 'deactivating')
                            finishWithResult('done');
                    }).catch(() => {});
                    return GLib.SOURCE_CONTINUE;
                });
            }).catch(err => {
                if (finished)
                    return;
                cleanup();
                reject(err);
            });
        });
    }

    async start(cancellable = null) {
        const state = await this.getState(cancellable);
        if (!state.installed)
            throw new Error('OpenSSH server unit not found (ssh.service / sshd.service).');
        const target = state.serviceUnit ?? state.socketUnit;
        await this._runUnitJob('StartUnit', target, cancellable);
    }

    async stop({disconnectSessions = true} = {}, cancellable = null) {
        const state = await this.getState(cancellable);
        for (const unit of state.activeUnits)
            await this._runUnitJob('StopUnit', unit, cancellable);

        if (disconnectSessions)
            await this._terminateSshSessions(cancellable);
    }

    async _terminateSshSessions(cancellable = null) {
        let reply;
        try {
            reply = await dbusCall(
                this._bus,
                LOGIN1_BUS,
                LOGIN1_PATH,
                LOGIN1_MANAGER_IFACE,
                'ListSessions',
                null,
                new GLib.VariantType('(a(susso))'),
                Gio.DBusCallFlags.NONE,
                QUERY_TIMEOUT_MS,
                cancellable,
            );
        } catch {
            return;
        }

        const [sessions] = reply.deepUnpack();
        for (const [sessionId, , , , sessionPath] of sessions) {
            try {
                const props = await this._getProps(LOGIN1_BUS, sessionPath, LOGIN1_SESSION_IFACE, ['Service', 'State', 'Remote'], cancellable);
                const service = typeof props.Service === 'string' ? props.Service : '';
                const state = typeof props.State === 'string' ? props.State : '';
                if (props.Remote === true && service.startsWith('ssh') && state !== 'closing') {
                    await dbusCall(
                        this._bus,
                        LOGIN1_BUS,
                        LOGIN1_PATH,
                        LOGIN1_MANAGER_IFACE,
                        'TerminateSession',
                        new GLib.Variant('(s)', [sessionId]),
                        null,
                        Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION,
                        INTERACTIVE_TIMEOUT_MS,
                        cancellable,
                    );
                }
            } catch (e) {
                if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                    throw e;
                if (isAuthCancelledError(e))
                    break;
                console.debug(`[ssh-quick-toggle] TerminateSession(${sessionId}): ${e.message}`);
            }
        }
    }

    destroy() {
        this._destroyed = true;
        if (this._debounceTimer) {
            GLib.source_remove(this._debounceTimer);
            this._debounceTimer = 0;
        }
        this._clearUnitSignals();
        if (this._subscribed) {
            this._subscribed = false;
            this._bus.call(
                SYSTEMD_BUS,
                SYSTEMD_PATH,
                SYSTEMD_MANAGER_IFACE,
                'Unsubscribe',
                null,
                null,
                Gio.DBusCallFlags.NONE,
                2000,
                null,
                (conn, res) => {
                    try {
                        conn.call_finish(res);
                    } catch {
                        // Ignore during extension teardown
                    }
                },
            );
        }
    }
}
