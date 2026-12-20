import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {isAuthCancelledError, parseSocketListenPorts, pickVariantDict} from './parsers.ts';
import {errorMessage, isCancelledError} from './system.ts';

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
const REFRESH_TIMEOUT_MS = 3000;
const INTERACTIVE_TIMEOUT_MS = 120000;
const JOB_POLL_INTERVAL_MS = 250;
const JOB_TIMEOUT_MS = 30000;
const DISCOVERY_TTL_US = 60 * 1000 * 1000;

/** Current state of the SSH units and Avahi, as read from systemd. */
export interface SystemdUnitState {
    installed: boolean;
    /** False when org.freedesktop.systemd1 is not on the bus at all. */
    systemdAvailable: boolean;
    active: boolean;
    serviceUnit: string | null;
    socketUnit: string | null;
    activeUnits: string[];
    socketPorts: number[];
    mdnsActive: boolean;
}

/** Last ActiveState/SubState/LoadState seen in a PropertiesChanged signal. */
interface UnitSignalState {
    active: unknown;
    sub: unknown;
    load: unknown;
}

function dbusCall(
    bus: Gio.DBusConnection,
    busName: string,
    objectPath: string,
    ifaceName: string,
    methodName: string,
    parameters: GLib.Variant | null,
    replyType: GLib.VariantType | null,
    flags: Gio.DBusCallFlags,
    timeoutMs: number,
    cancellable: Gio.Cancellable | null,
): Promise<GLib.Variant> {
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
            (_conn, res) => {
                try {
                    resolve(bus.call_finish(res));
                } catch (e) {
                    reject(e);
                }
            },
        );
    });
}

function isUnitActiveState(activeState: unknown): boolean {
    return activeState === 'active' || activeState === 'activating' || activeState === 'reloading';
}

/** True for bus errors that mean systemd itself is not reachable, not that a unit is missing. */
function isSystemdUnavailableError(err: unknown): boolean {
    if (!(err instanceof GLib.Error))
        return false;
    return err.matches(Gio.DBusError, Gio.DBusError.SERVICE_UNKNOWN) ||
        err.matches(Gio.DBusError, Gio.DBusError.NAME_HAS_NO_OWNER) ||
        err.matches(Gio.DBusError, Gio.DBusError.DISCONNECTED) ||
        err.matches(Gio.DBusError, Gio.DBusError.NO_REPLY) ||
        err.matches(Gio.DBusError, Gio.DBusError.TIMEOUT) ||
        err.matches(Gio.DBusError, Gio.DBusError.NO_SERVER) ||
        err.matches(Gio.DBusError, Gio.DBusError.IO_ERROR);
}

/**
 * Controls OpenSSH systemd units and active login1 SSH sessions over D-Bus
 * using Polkit interactive authorization (zero pkexec or external root scripts).
 */
/** Test seams: the user bus and throwaway units stand in for the system bus and OpenSSH. */
export interface SystemdSshControllerOptions {
    bus?: Gio.DBusConnection;
    unitCandidates?: readonly string[];
    avahiUnit?: string;
}

export class SystemdSshController {
    private readonly _bus: Gio.DBusConnection;
    private readonly _onChange: () => void;
    private readonly _unitCandidates: readonly string[];
    private readonly _avahiUnit: string;
    private _destroyed = false;
    private _subscribed = false;
    private _signalIds: number[] = [];
    private _debounceTimer = 0;

    private readonly _units = new Map<string, string>(); // canonical unit Id -> objectPath
    private readonly _lastStates = new Map<string, UnitSignalState>(); // objectPath -> last state seen in a signal
    private _avahiPath: string | null = null;
    private _discovered = false;
    private _discoveredAt = 0;
    private _discovering: Promise<void> | null = null;
    private _systemdAvailable = true;

    constructor(onChange: () => void, options: SystemdSshControllerOptions = {}) {
        this._bus = options.bus ?? Gio.DBus.system;
        this._onChange = onChange;
        this._unitCandidates = options.unitCandidates ?? SSH_UNIT_CANDIDATES;
        this._avahiUnit = options.avahiUnit ?? AVAHI_UNIT;
    }

    async init(cancellable: Gio.Cancellable | null = null): Promise<void> {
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
            console.debug(`[ssh-quick-toggle] systemd Subscribe skipped: ${errorMessage(e)}`);
        }

        await this._discoverUnits(cancellable);
    }

    /**
     * Re-discovers the units when the cached result is older than DISCOVERY_TTL_US.
     * Called when the user opens the menu, so a system without OpenSSH is not
     * re-probed on every refresh.
     */
    async refreshDiscovery(cancellable: Gio.Cancellable | null = null): Promise<void> {
        if (this._destroyed)
            return;
        if (this._discovering) {
            await this._discovering;
            return;
        }
        if (this._discovered && GLib.get_monotonic_time() - this._discoveredAt < DISCOVERY_TTL_US)
            return;
        await this._discoverUnits(cancellable);
    }

    private async _discoverUnits(cancellable: Gio.Cancellable | null = null): Promise<void> {
        if (this._discovering)
            return await this._discovering;
        const promise = this._doDiscoverUnits(cancellable);
        this._discovering = promise;
        try {
            await promise;
        } finally {
            if (this._discovering === promise)
                this._discovering = null;
        }
    }

    private async _doDiscoverUnits(cancellable: Gio.Cancellable | null = null): Promise<void> {
        this._clearUnitSignals();
        this._units.clear();
        this._avahiPath = null;

        let unavailable = false;
        for (const candidate of this._unitCandidates) {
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
                    REFRESH_TIMEOUT_MS,
                    cancellable,
                );
                const [unitPath] = reply.deepUnpack<[string]>();
                const props = await this._getProps(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, ['LoadState', 'Id'], cancellable, REFRESH_TIMEOUT_MS);
                if (props.LoadState === 'loaded' && typeof props.Id === 'string') {
                    if (!this._units.has(props.Id)) {
                        this._units.set(props.Id, unitPath);
                        this._watchUnitProperties(unitPath);
                    }
                }
            } catch (e) {
                if (isCancelledError(e))
                    throw e;
                if (isSystemdUnavailableError(e)) {
                    unavailable = true;
                    break;
                }
            }
        }

        if (!unavailable) {
            try {
                const reply = await dbusCall(
                    this._bus,
                    SYSTEMD_BUS,
                    SYSTEMD_PATH,
                    SYSTEMD_MANAGER_IFACE,
                    'LoadUnit',
                    new GLib.Variant('(s)', [this._avahiUnit]),
                    new GLib.VariantType('(o)'),
                    Gio.DBusCallFlags.NONE,
                    REFRESH_TIMEOUT_MS,
                    cancellable,
                );
                const [avahiPath] = reply.deepUnpack<[string]>();
                const props = await this._getProps(SYSTEMD_BUS, avahiPath, SYSTEMD_UNIT_IFACE, ['LoadState'], cancellable, REFRESH_TIMEOUT_MS);
                if (props.LoadState === 'loaded') {
                    this._avahiPath = avahiPath;
                    this._watchUnitProperties(avahiPath);
                }
            } catch (e) {
                if (isCancelledError(e))
                    throw e;
                if (isSystemdUnavailableError(e))
                    unavailable = true;
            }
        }

        this._systemdAvailable = !unavailable;
        this._discovered = true;
        this._discoveredAt = GLib.get_monotonic_time();
    }

    private _watchUnitProperties(unitPath: string): void {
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
                const read = (name: string): unknown => changed.lookup_value(name, null)?.unpack<unknown>();
                const last: Partial<UnitSignalState> = this._lastStates.get(unitPath) ?? {};
                const state: UnitSignalState = {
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

    private _scheduleChange(): void {
        if (this._destroyed || this._debounceTimer)
            return;
        this._debounceTimer = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 200, () => {
            this._debounceTimer = 0;
            if (!this._destroyed)
                this._onChange?.();
            return GLib.SOURCE_REMOVE;
        });
    }

    private _clearUnitSignals(): void {
        for (const id of this._signalIds)
            this._bus.signal_unsubscribe(id);
        this._signalIds = [];
        this._lastStates.clear();
    }

    // GetAll, then unpack only `names` (see pickVariantDict: unpacking every property floods the log).
    private async _getProps(busName: string, objectPath: string, ifaceName: string, names: readonly string[], cancellable: Gio.Cancellable | null = null, timeoutMs = QUERY_TIMEOUT_MS): Promise<Record<string, unknown>> {
        const reply = await dbusCall(
            this._bus,
            busName,
            objectPath,
            DBUS_PROPS_IFACE,
            'GetAll',
            new GLib.Variant('(s)', [ifaceName]),
            new GLib.VariantType('(a{sv})'),
            Gio.DBusCallFlags.NONE,
            timeoutMs,
            cancellable,
        );
        return pickVariantDict(reply.get_child_value(0), names);
    }

    // Properties.Get for a single property: GetAll would deserialize every property of the unit.
    private async _getProp(busName: string, objectPath: string, ifaceName: string, propName: string, cancellable: Gio.Cancellable | null = null, timeoutMs = QUERY_TIMEOUT_MS): Promise<unknown> {
        const reply = await dbusCall(
            this._bus,
            busName,
            objectPath,
            DBUS_PROPS_IFACE,
            'Get',
            new GLib.Variant('(ss)', [ifaceName, propName]),
            new GLib.VariantType('(v)'),
            Gio.DBusCallFlags.NONE,
            timeoutMs,
            cancellable,
        );
        const [variant] = reply.recursiveUnpack<[unknown]>();
        return variant;
    }

    async getState(cancellable: Gio.Cancellable | null = null, timeoutMs = REFRESH_TIMEOUT_MS): Promise<SystemdUnitState> {
        if (!this._discovered || this._discovering)
            await this._discoverUnits(cancellable);

        const entries = [...this._units.entries()];
        const avahiPath = this._avahiPath;

        // Independent queries run in parallel; one slow unit must not delay the others.
        const [unitStates, mdnsActive] = await Promise.all([
            Promise.all(entries.map(async ([id, unitPath]) => {
                try {
                    const activeState = await this._getProp(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, 'ActiveState', cancellable, timeoutMs);
                    return {id, unitPath, active: isUnitActiveState(activeState)};
                } catch (e) {
                    if (isCancelledError(e))
                        throw e;
                    return {id, unitPath, active: false};
                }
            })),
            avahiPath
                ? this._getProp(SYSTEMD_BUS, avahiPath, SYSTEMD_UNIT_IFACE, 'ActiveState', cancellable, timeoutMs)
                    .then(activeState => activeState === 'active')
                    .catch((e: unknown) => {
                        if (isCancelledError(e))
                            throw e;
                        return false;
                    })
                : Promise.resolve(false),
        ]);

        let serviceUnit: string | null = null;
        let socketUnit: string | null = null;
        const activeServices: string[] = [];
        const activeSockets: {id: string; unitPath: string}[] = [];
        for (const {id, unitPath, active} of unitStates) {
            if (id.endsWith('.socket')) {
                if (!socketUnit)
                    socketUnit = id;
                if (active)
                    activeSockets.push({id, unitPath});
            } else {
                if (!serviceUnit)
                    serviceUnit = id;
                if (active)
                    activeServices.push(id);
            }
        }

        let socketPorts: number[] = [];
        if (activeSockets.length > 0) {
            const listens = await Promise.all(activeSockets.map(async ({unitPath}) => {
                try {
                    const listen = await this._getProp(SYSTEMD_BUS, unitPath, SYSTEMD_SOCKET_IFACE, 'Listen', cancellable, timeoutMs);
                    return parseSocketListenPorts(listen);
                } catch (e) {
                    if (isCancelledError(e))
                        throw e;
                    return [];
                }
            }));
            for (const parsed of listens) {
                if (parsed.length > 0)
                    socketPorts = parsed;
            }
        }

        const active = activeServices.length > 0 || activeSockets.length > 0;
        const installed = serviceUnit !== null || socketUnit !== null;

        return {
            installed,
            systemdAvailable: this._systemdAvailable,
            active,
            serviceUnit,
            socketUnit,
            // Stop socket units first so systemd does not re-spawn the service on new connections
            activeUnits: [...activeSockets.map(socket => socket.id), ...activeServices],
            socketPorts,
            mdnsActive,
        };
    }

    private async _runUnitJob(methodName: string, unitName: string, cancellable: Gio.Cancellable | null = null): Promise<void> {
        // Captured once: a re-discovery during the job must not make the poll lose the unit.
        const unitPath = this._units.get(unitName) ?? null;
        if (!unitPath)
            throw new Error(`${methodName} ${unitName}: unit not found`);

        let targetJobPath: string | null = null;
        let finished = false;
        const bufferedJobs = new Map<string, string>();
        let subId = 0;
        let cancelId = 0;
        let pollId = 0;
        let timeoutId = 0;

        return await new Promise<void>((resolve, reject) => {
            const cleanup = (): void => {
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
                if (timeoutId) {
                    GLib.source_remove(timeoutId);
                    timeoutId = 0;
                }
                bufferedJobs.clear();
            };

            const finishWithResult = (result: string): void => {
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
                    const [, jobPath, , result] = params.deepUnpack<[number, string, string, string]>();
                    if (targetJobPath && jobPath === targetJobPath)
                        finishWithResult(result);
                    else
                        bufferedJobs.set(jobPath, result);
                },
            );

            if (cancellable) {
                const cancel = cancellable;
                cancelId = cancel.connect(() => {
                    if (finished)
                        return;
                    // g_cancellable_disconnect() blocks until the running handler returns, so it
                    // cannot be called from inside the handler; defer it to an idle.
                    const id = cancelId;
                    cancelId = 0;
                    GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
                        cancel.disconnect(id);
                        return GLib.SOURCE_REMOVE;
                    });
                    cleanup();
                    reject(GLib.Error.new_literal(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED, 'Cancelled'));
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
                const [jobPath] = reply.deepUnpack<[string]>();
                targetJobPath = jobPath;
                const buffered = bufferedJobs.get(jobPath);
                if (buffered !== undefined) {
                    finishWithResult(buffered);
                    return;
                }

                // Overall job timeout: a missed JobRemoved or a unit that never settles must
                // not leave the toggle busy forever. It starts after the (interactive) call
                // returns, so a slow Polkit prompt is not cut short.
                timeoutId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, JOB_TIMEOUT_MS, () => {
                    timeoutId = 0;
                    if (!finished) {
                        cleanup();
                        reject(new Error(`${methodName} ${unitName}: timed out after ${JOB_TIMEOUT_MS / 1000} s`));
                    }
                    return GLib.SOURCE_REMOVE;
                });

                // Guard against missed signals: poll the unit state until JobRemoved or the unit settles.
                const desiredActive = methodName === 'StartUnit';
                let pollBusy = false;
                pollId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, JOB_POLL_INTERVAL_MS, () => {
                    if (finished)
                        return GLib.SOURCE_REMOVE;
                    // One query at a time: a hung systemd must not accumulate a call per tick.
                    if (pollBusy)
                        return GLib.SOURCE_CONTINUE;
                    pollBusy = true;
                    this._pollJobUnit(unitPath, desiredActive, cancellable)
                        .then(result => {
                            if (!finished && result !== null)
                                finishWithResult(result);
                        })
                        .catch(() => {})
                        .finally(() => {
                            pollBusy = false;
                        });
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

    // One look at the unit while its job runs: the job's outcome when the unit alone tells it, else null.
    private async _pollJobUnit(unitPath: string, desiredActive: boolean, cancellable: Gio.Cancellable | null): Promise<string | null> {
        const activeState = await this._getProp(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, 'ActiveState', cancellable, QUERY_TIMEOUT_MS);
        if (!desiredActive)
            return !isUnitActiveState(activeState) && activeState !== 'deactivating' ? 'done' : null;
        if (isUnitActiveState(activeState) && activeState !== 'activating')
            return 'done';
        if (activeState !== 'failed' && activeState !== 'inactive')
            return null;
        // A start job can wait behind its dependencies while the unit is still inactive: the start failed only
        // when no job is pending on the unit any more.
        const job = await this._getProp(SYSTEMD_BUS, unitPath, SYSTEMD_UNIT_IFACE, 'Job', cancellable, QUERY_TIMEOUT_MS);
        const jobId = Array.isArray(job) ? Number(job[0]) : 0;
        return jobId === 0 ? String(activeState) : null;
    }

    async start(cancellable: Gio.Cancellable | null = null): Promise<void> {
        const state = await this.getState(cancellable, QUERY_TIMEOUT_MS);
        const target = state.serviceUnit ?? state.socketUnit;
        if (!target)
            throw new Error('OpenSSH server unit not found (ssh.service / sshd.service).');
        await this._runUnitJob('StartUnit', target, cancellable);
    }

    async stop({disconnectSessions = true}: {disconnectSessions?: boolean} = {}, cancellable: Gio.Cancellable | null = null): Promise<void> {
        const state = await this.getState(cancellable, QUERY_TIMEOUT_MS);
        for (const unit of state.activeUnits)
            await this._runUnitJob('StopUnit', unit, cancellable);

        if (disconnectSessions)
            await this._terminateSshSessions(cancellable);
    }

    private async _terminateSshSessions(cancellable: Gio.Cancellable | null = null): Promise<void> {
        let reply: GLib.Variant;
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

        const [sessions] = reply.deepUnpack<[[string, number, string, string, string][]]>();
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
                if (isCancelledError(e))
                    throw e;
                if (isAuthCancelledError(e))
                    break;
                console.debug(`[ssh-quick-toggle] TerminateSession(${sessionId}): ${errorMessage(e)}`);
            }
        }
    }

    destroy(): void {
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
                        conn?.call_finish(res);
                    } catch {
                        // Ignore during extension teardown
                    }
                },
            );
        }
    }
}
