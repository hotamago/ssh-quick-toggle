import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

import {
    buildConnectionCommands,
    formatHostKeyFingerprint,
    parseDefaultRouteIfaces,
    parseIpAddresses,
    parseSsPeers,
    prioritizeAddresses,
    resolveSshdPorts,
} from './parsers.js';

const HOST_KEY_CANDIDATES = [
    '/etc/ssh/ssh_host_ed25519_key.pub',
    '/etc/ssh/ssh_host_ecdsa_key.pub',
    '/etc/ssh/ssh_host_rsa_key.pub',
];

const textDecoder = new TextDecoder();

function findTool(name) {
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

function runCommand(argv, cancellable = null) {
    return new Promise((resolve, reject) => {
        let proc;
        try {
            proc = Gio.Subprocess.new(
                argv,
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
            );
        } catch (e) {
            reject(e);
            return;
        }

        proc.communicate_utf8_async(null, cancellable, (p, res) => {
            try {
                const [, stdout, stderr] = p.communicate_utf8_finish(res);
                resolve({
                    ok: p.get_successful(),
                    stdout: stdout ?? '',
                    stderr: stderr ?? '',
                });
            } catch (e) {
                reject(e);
            }
        });
    });
}

function readFileText(path, cancellable = null) {
    return new Promise((resolve, reject) => {
        const file = Gio.File.new_for_path(path);
        file.load_contents_async(cancellable, (f, res) => {
            try {
                const [ok, contents] = f.load_contents_finish(res);
                resolve(ok ? textDecoder.decode(contents) : null);
            } catch (e) {
                if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                    reject(e);
                else
                    resolve(null);
            }
        });
    });
}

function listDir(path, cancellable = null) {
    return new Promise((resolve, reject) => {
        const dir = Gio.File.new_for_path(path);
        dir.enumerate_children_async(
            Gio.FILE_ATTRIBUTE_STANDARD_NAME,
            Gio.FileQueryInfoFlags.NONE,
            GLib.PRIORITY_DEFAULT,
            cancellable,
            (d, res) => {
                let enumerator;
                try {
                    enumerator = d.enumerate_children_finish(res);
                } catch (e) {
                    if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
                        reject(e);
                    else
                        resolve([]);
                    return;
                }

                const names = [];
                const nextBatch = () => {
                    enumerator.next_files_async(64, GLib.PRIORITY_DEFAULT, cancellable, (eObj, batchRes) => {
                        try {
                            const files = eObj.next_files_finish(batchRes);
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
                            if (err.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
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

export async function readSshPorts(socketPorts, portOverride, cancellable = null) {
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

async function readDefaultRouteIfaces(ipBin, cancellable = null) {
    try {
        const res = await runCommand([ipBin, '-j', 'route', 'show', 'default'], cancellable);
        return res.ok ? parseDefaultRouteIfaces(res.stdout) : [];
    } catch (e) {
        if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
            throw e;
        return [];
    }
}

/**
 * Lists global addresses of real interfaces, those on the default-route interface first.
 */
export async function readAddresses(includeIpv6, cancellable = null) {
    const ipBin = findTool('ip');
    if (!ipBin)
        return [];
    try {
        const [res, defaultIfaces] = await Promise.all([
            runCommand([ipBin, '-j', 'addr', 'show', 'up'], cancellable),
            readDefaultRouteIfaces(ipBin, cancellable),
        ]);
        if (!res.ok)
            return [];
        return prioritizeAddresses(parseIpAddresses(res.stdout, {includeIpv6}), defaultIfaces);
    } catch (e) {
        if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
            throw e;
        return [];
    }
}

export async function readHostKeyFingerprint(cancellable = null) {
    const crypto = {
        base64Decode: GLib.base64_decode,
        sha256Hex: bytes => GLib.compute_checksum_for_data(GLib.ChecksumType.SHA256, bytes),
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

export async function readActivePeers(ports, cancellable = null) {
    const ssBin = findTool('ss');
    if (!ssBin)
        return [];
    try {
        const res = await runCommand([ssBin, '-Htn', 'state', 'established'], cancellable);
        if (!res.ok)
            return [];
        return parseSsPeers(res.stdout, ports);
    } catch (e) {
        if (e.matches?.(Gio.IOErrorEnum, Gio.IOErrorEnum.CANCELLED))
            throw e;
        return [];
    }
}

/**
 * Collects current SSH status without spawning ip/ss or reading host keys when inactive.
 */
export async function collectSshStatus(systemd, settings, mdnsLabel, cancellable = null) {
    const unitState = await systemd.getState(cancellable);
    const userOverride = settings.get_string('username-override').trim();
    const user = userOverride || GLib.get_user_name();
    const host = GLib.get_host_name();

    if (!unitState.installed || !unitState.active) {
        return {
            installed: unitState.installed,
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
        };
    }

    const portOverride = settings.get_int('port-override');
    const showFingerprint = settings.get_boolean('show-fingerprint');
    const showMdns = settings.get_boolean('show-mdns');
    const showIpv6 = settings.get_boolean('show-ipv6');

    const ports = await readSshPorts(unitState.socketPorts, portOverride, cancellable);
    const primaryPort = ports[0] ?? 22;

    const [addresses, fingerprint, peers] = await Promise.all([
        readAddresses(showIpv6, cancellable),
        showFingerprint ? readHostKeyFingerprint(cancellable) : Promise.resolve(''),
        readActivePeers(ports, cancellable),
    ]);

    const commands = buildConnectionCommands({
        user,
        host,
        port: primaryPort,
        addresses,
        mdnsActive: unitState.mdnsActive,
        showMdns,
        mdnsLabel,
    });

    return {
        installed: true,
        active: true,
        user,
        host,
        port: primaryPort,
        ports,
        addresses,
        commands,
        fingerprint,
        peers,
        mdnsActive: unitState.mdnsActive,
    };
}
