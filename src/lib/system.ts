import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {
    buildConnectionCommands,
    comparePeerAddresses,
    formatHostKeyFingerprint,
    parseIpAddresses,
    parseProcNetIpv6RouteDefaults,
    parseProcNetRouteDefaults,
    parseProcNetTcpPeers,
    prioritizeAddresses,
    resolveSshdPorts,
    type ConnectionCommand,
    type CryptoHelpers,
    type PrioritizedAddress,
} from './parsers.ts';
import type {SystemdSshController, SystemdUnitState} from './systemd.ts';

const HOST_KEY_CANDIDATES = [
    '/etc/ssh/ssh_host_ed25519_key.pub',
    '/etc/ssh/ssh_host_ecdsa_key.pub',
    '/etc/ssh/ssh_host_rsa_key.pub',
];

const textDecoder = new TextDecoder();

interface CommandResult {
    ok: boolean;
    stdout: string;
    stderr: string;
}

/** Current SSH server state as shown in the menu. */
export interface SshStatus {
    installed: boolean;
    /** False when org.freedesktop.systemd1 is not on the bus at all. */
    systemdAvailable: boolean;
    active: boolean;
    user: string;
    host: string;
    port: number;
    ports: number[];
    addresses: PrioritizedAddress[];
    commands: ConnectionCommand[];
    fingerprint: string;
    peers: string[];
    mdnsActive: boolean;
    /** True when the `ip` tool is not installed, so an empty address list is not a network problem. */
    ipMissing: boolean;
}

/**
 * GIO throws GLib.Error; plain JS code throws Error. Both carry a string message.
 */
export function errorMessage(err: unknown): string {
    if (typeof err === 'object' && err !== null && 'message' in err && typeof err.message === 'string')
        return err.message;
    return String(err);
}

/** True for the GIO cancellation error that teardown paths must not log. */
export function isCancelledError(err: unknown): boolean {
    return err instanceof GLib.Error && err.matches(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED);
}

function findTool(name: string): string | null {
    const inPath = GLib.find_program_in_path(name);
    if (inPath)
        return inPath;
    for (const dir of ['/usr/sbin', '/sbin', '/usr/bin', '/bin']) {
        const candidate = `${dir}/${name}`;
        if (GLib.file_test(candidate, GLib.FileTest.IS_EXECUTABLE))
            return candidate;
    }
    return null;
}

function runCommand(argv: string[], cancellable: Gio.Cancellable | null = null): Promise<CommandResult> {
    return new Promise((resolve, reject) => {
        let proc: Gio.Subprocess;
        try {
            proc = Gio.Subprocess.new(
                argv,
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
            );
        } catch (e) {
            reject(e);
            return;
        }

        let cancelId = 0;
        if (cancellable) {
            cancelId = cancellable.connect(() => {
                // Cancelling communicate_utf8_async does not kill the child; force it so
                // teardown never leaves an `ip` process behind.
                proc.force_exit();
            });
        }

        proc.communicate_utf8_async(null, cancellable, (_p, res) => {
            if (cancelId && cancellable) {
                cancellable.disconnect(cancelId);
                cancelId = 0;
            }
            try {
                const [, stdout, stderr] = proc.communicate_utf8_finish(res);
                resolve({
                    ok: proc.get_successful(),
                    stdout: stdout ?? '',
                    stderr: stderr ?? '',
                });
            } catch (e) {
                reject(e);
            }
        });
    });
}

function readFileText(path: string, cancellable: Gio.Cancellable | null = null): Promise<string | null> {
    return new Promise((resolve, reject) => {
        const file = Gio.File.new_for_path(path);
        file.load_contents_async(cancellable, (_f, res) => {
            try {
                const [ok, contents] = file.load_contents_finish(res);
                resolve(ok ? textDecoder.decode(contents) : null);
            } catch (e) {
                if (isCancelledError(e))
                    reject(e);
                else
                    resolve(null);
            }
        });
    });
}

function listDir(path: string, cancellable: Gio.Cancellable | null = null): Promise<string[]> {
    return new Promise((resolve, reject) => {
        const dir = Gio.File.new_for_path(path);
        dir.enumerate_children_async(
            Gio.FILE_ATTRIBUTE_STANDARD_NAME,
            Gio.FileQueryInfoFlags.NONE,
            GLib.PRIORITY_DEFAULT,
            cancellable,
            (_d, res) => {
                let enumerator: Gio.FileEnumerator;
                try {
                    enumerator = dir.enumerate_children_finish(res);
                } catch (e) {
                    if (isCancelledError(e))
                        reject(e);
                    else
                        resolve([]);
                    return;
                }

                const names: string[] = [];
                const nextBatch = (): void => {
                    enumerator.next_files_async(64, GLib.PRIORITY_DEFAULT, cancellable, (_eObj, batchRes) => {
                        try {
                            const files = enumerator.next_files_finish(batchRes);
                            if (!files || files.length === 0) {
                                enumerator.close_async(GLib.PRIORITY_DEFAULT, null, null);
                                resolve(names);
                                return;
                            }
                            for (const info of files)
                                names.push(info.get_name());
                            nextBatch();
                        } catch (err) {
                            enumerator.close_async(GLib.PRIORITY_DEFAULT, null, null);
                            if (isCancelledError(err))
                                reject(err);
                            else
                                resolve(names);
                        }
                    });
                };
                nextBatch();
            },
        );
    });
}

export async function readSshPorts(socketPorts: number[], portOverride: number, cancellable: Gio.Cancellable | null = null): Promise<number[]> {
    if (portOverride > 0)
        return [portOverride];
    if (Array.isArray(socketPorts) && socketPorts.length > 0)
        return socketPorts;
    return await resolveSshdPorts(
        path => readFileText(path, cancellable),
        path => listDir(path, cancellable),
        '/etc/ssh/sshd_config',
    );
}

/** Result of one address read: the addresses plus whether the `ip` tool is missing. */
export interface AddressReadResult {
    addresses: PrioritizedAddress[];
    ipMissing: boolean;
}

interface InflightAddressRead {
    promise: Promise<AddressReadResult>;
    generation: number;
    includeIpv6: boolean;
}

/**
 * Caches the address list so `ip -j addr show up` runs only after invalidate() or an
 * IPv6 toggle change, never on every status poll.
 */
export class AddressReader {
    private _cache: AddressReadResult | null = null;
    private _includeIpv6 = false;
    private _inflight: InflightAddressRead | null = null;
    private _generation = 0;

    invalidate(): void {
        this._cache = null;
        this._generation++;
    }

    async read(includeIpv6: boolean, cancellable: Gio.Cancellable | null = null): Promise<AddressReadResult> {
        for (;;) {
            if (this._cache && this._includeIpv6 === includeIpv6)
                return this._cache;

            const inflight = this._inflight;
            if (inflight) {
                if (inflight.generation === this._generation && inflight.includeIpv6 === includeIpv6) {
                    const result = await inflight.promise;
                    // An invalidate() while waiting makes the result stale; read again.
                    if (inflight.generation === this._generation)
                        return result;
                    continue;
                }
                // The in-flight read predates the last invalidate() or used another IPv6 setting:
                // wait for it to end (never spawn two `ip` processes at once), then read fresh.
                try {
                    await inflight.promise;
                } catch {
                    // The stale read failed or was cancelled; the fresh read below reports its own result.
                }
                continue;
            }

            const generation = this._generation;
            const promise = this._read(includeIpv6, cancellable, generation);
            this._inflight = {promise, generation, includeIpv6};
            try {
                return await promise;
            } finally {
                if (this._inflight?.promise === promise)
                    this._inflight = null;
            }
        }
    }

    private async _read(includeIpv6: boolean, cancellable: Gio.Cancellable | null, generation: number): Promise<AddressReadResult> {
        const ipBin = findTool('ip');
        if (!ipBin)
            return {addresses: [], ipMissing: true};
        try {
            const [res, routeText, route6Text] = await Promise.all([
                runCommand([ipBin, '-j', 'addr', 'show', 'up'], cancellable),
                readFileText('/proc/net/route', cancellable),
                readFileText('/proc/net/ipv6_route', cancellable),
            ]);
            if (!res.ok)
                return {addresses: [], ipMissing: false};
            const defaultIfaces = [
                ...new Set([
                    ...parseProcNetRouteDefaults(routeText),
                    ...parseProcNetIpv6RouteDefaults(route6Text),
                ]),
            ];
            const result: AddressReadResult = {
                addresses: prioritizeAddresses(
                    parseIpAddresses(res.stdout, {includeIpv6}),
                    defaultIfaces,
                ),
                ipMissing: false,
            };
            if (generation === this._generation) {
                this._cache = result;
                this._includeIpv6 = includeIpv6;
            }
            return result;
        } catch (e) {
            if (isCancelledError(e))
                throw e;
            return {addresses: [], ipMissing: false};
        }
    }
}

const SSHD_CONFIG_PATH = '/etc/ssh/sshd_config';
const SSHD_CONFIG_DIR = '/etc/ssh/sshd_config.d';
const SSH_DIR = '/etc/ssh';

/**
 * Caches the resolved sshd ports and the host key fingerprint. File monitors on the files
 * they come from invalidate them; the monitors exist only while SSH is active.
 */
export class SshDataCache {
    private _ports: number[] | null = null;
    private _portsKey = '';
    private _fingerprint: string | null = null;
    private _monitors: Gio.FileMonitor[] = [];
    private _monitorIds: number[] = [];
    private _monitorsOn = false;

    async getPorts(socketPorts: number[], portOverride: number, cancellable: Gio.Cancellable | null = null): Promise<number[]> {
        const key = `${portOverride}|${socketPorts.join(',')}`;
        if (this._ports && this._portsKey === key)
            return this._ports;
        const ports = await readSshPorts(socketPorts, portOverride, cancellable);
        this._ports = ports;
        this._portsKey = key;
        return ports;
    }

    async getFingerprint(cancellable: Gio.Cancellable | null = null): Promise<string> {
        if (this._fingerprint !== null)
            return this._fingerprint;
        const fingerprint = await readHostKeyFingerprint(cancellable);
        this._fingerprint = fingerprint;
        return fingerprint;
    }

    invalidatePorts(): void {
        this._ports = null;
        this._portsKey = '';
    }

    invalidateFingerprint(): void {
        this._fingerprint = null;
    }

    setMonitorsEnabled(enabled: boolean): void {
        if (enabled)
            this._createMonitors();
        else
            this._destroyMonitors();
    }

    destroy(): void {
        this._destroyMonitors();
    }

    private _createMonitors(): void {
        // Tried once per activation, so a monitor that fails is not retried (and logged) on every refresh.
        if (this._monitorsOn)
            return;
        this._monitorsOn = true;

        this._watch(
            () => Gio.File.new_for_path(SSHD_CONFIG_PATH).monitor_file(Gio.FileMonitorFlags.NONE, null),
            () => this.invalidatePorts(),
        );
        this._watch(
            () => Gio.File.new_for_path(SSHD_CONFIG_DIR).monitor_directory(Gio.FileMonitorFlags.NONE, null),
            () => this.invalidatePorts(),
        );
        this._watch(
            () => Gio.File.new_for_path(SSH_DIR).monitor_directory(Gio.FileMonitorFlags.NONE, null),
            (_monitor, file) => {
                const name = file.get_basename() ?? '';
                if (name.startsWith('ssh_host_'))
                    this.invalidateFingerprint();
            },
        );
    }

    // A monitor that cannot be created (no inotify watches left, an unusual /etc layout) only costs freshness:
    // the cached value then lives until the next unit state or setting change.
    private _watch(create: () => Gio.FileMonitor, onChange: (monitor: Gio.FileMonitor, file: Gio.File) => void): void {
        try {
            const monitor = create();
            this._monitorIds.push(monitor.connect('changed', onChange));
            this._monitors.push(monitor);
        } catch (e) {
            console.warn(`[ssh-quick-toggle] file monitor: ${errorMessage(e)}`);
        }
    }

    private _destroyMonitors(): void {
        for (let i = 0; i < this._monitors.length; i++) {
            const monitor = this._monitors[i];
            const id = this._monitorIds[i];
            if (id)
                monitor.disconnect(id);
            monitor.cancel();
        }
        this._monitors = [];
        this._monitorIds = [];
        this._monitorsOn = false;
    }
}

export async function readHostKeyFingerprint(cancellable: Gio.Cancellable | null = null): Promise<string> {
    const crypto: CryptoHelpers = {
        base64Decode: GLib.base64_decode,
        // compute_checksum_for_data only returns null for an invalid checksum type, which cannot happen here.
        sha256Hex: bytes => GLib.compute_checksum_for_data(GLib.ChecksumType.SHA256, bytes) as string,
        base64Encode: GLib.base64_encode,
    };

    for (const path of HOST_KEY_CANDIDATES) {
        const content = await readFileText(path, cancellable);
        if (!content)
            continue;
        const fp = formatHostKeyFingerprint(content, crypto);
        if (fp)
            return fp;
    }
    return '';
}

export async function readActivePeers(ports: number[], cancellable: Gio.Cancellable | null = null): Promise<string[]> {
    try {
        const [tcp, tcp6] = await Promise.all([
            readFileText('/proc/net/tcp', cancellable),
            readFileText('/proc/net/tcp6', cancellable),
        ]);
        // Sorted so the menu change key stays stable when the kernel reorders its hash table.
        return [
            ...parseProcNetTcpPeers(tcp, ports),
            ...parseProcNetTcpPeers(tcp6, ports),
        ].sort(comparePeerAddresses);
    } catch (e) {
        if (isCancelledError(e))
            throw e;
        return [];
    }
}

/**
 * Collects current SSH status without spawning processes or reading host keys when inactive.
 */
export async function collectSshStatus(
    systemd: SystemdSshController,
    settings: Gio.Settings,
    mdnsLabel: string,
    addressReader: AddressReader,
    cache: SshDataCache,
    cancellable: Gio.Cancellable | null = null,
): Promise<SshStatus> {
    const unitState: SystemdUnitState = await systemd.getState(cancellable);
    const userOverride = settings.get_string('username-override').trim();
    const user = userOverride || GLib.get_user_name();
    const host = GLib.get_host_name();

    if (!unitState.installed || !unitState.active) {
        return {
            installed: unitState.installed,
            systemdAvailable: unitState.systemdAvailable,
            active: false,
            user,
            host,
            port: 22,
            ports: [22],
            addresses: [],
            commands: [],
            fingerprint: '',
            peers: [],
            mdnsActive: unitState.mdnsActive,
            ipMissing: false,
        };
    }

    const portOverride = settings.get_int('port-override');
    const showFingerprint = settings.get_boolean('show-fingerprint');
    const showMdns = settings.get_boolean('show-mdns');
    const showIpv6 = settings.get_boolean('show-ipv6');

    const ports = await cache.getPorts(unitState.socketPorts, portOverride, cancellable);
    const primaryPort = ports[0] ?? 22;

    const [addressResult, fingerprint, peers] = await Promise.all([
        addressReader.read(showIpv6, cancellable),
        showFingerprint ? cache.getFingerprint(cancellable) : Promise.resolve(''),
        readActivePeers(ports, cancellable),
    ]);

    const commands = buildConnectionCommands({
        user,
        host,
        port: primaryPort,
        addresses: addressResult.addresses,
        mdnsActive: unitState.mdnsActive,
        showMdns,
        mdnsLabel,
    });

    return {
        installed: true,
        systemdAvailable: unitState.systemdAvailable,
        active: true,
        user,
        host,
        port: primaryPort,
        ports,
        addresses: addressResult.addresses,
        commands,
        fingerprint,
        peers,
        mdnsActive: unitState.mdnsActive,
        ipMissing: addressResult.ipMissing,
    };
}
