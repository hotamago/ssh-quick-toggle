const VIRTUAL_IFACE_PREFIXES = [
    'docker',
    'podman',
    'veth',
    'virbr',
    'br-',
    'cni',
    'lxc',
    'lxdbr',
    'incusbr',
    'flannel',
    'cali',
    'kube',
    'waydroid',
    'dummy',
    'sit',
    'gre',
];

const KIND_ORDER: Record<string, number> = {
    LAN: 0,
    'Wi-Fi': 1,
    USB: 2,
    Tailscale: 3,
    ZeroTier: 4,
    VPN: 5,
};

const VPN_PREFIXES = ['wg', 'tun', 'tap', 'nordlynx', 'mullvad', 'proton'];

const KEY_TYPE_LABELS: Record<string, string> = {
    'ssh-ed25519': 'ED25519',
    'ssh-ed25519-cert-v01@openssh.com': 'ED25519-CERT',
    'ecdsa-sha2-nistp256': 'ECDSA',
    'ecdsa-sha2-nistp384': 'ECDSA',
    'ecdsa-sha2-nistp521': 'ECDSA',
    'ecdsa-sha2-nistp256-cert-v01@openssh.com': 'ECDSA-CERT',
    'ecdsa-sha2-nistp384-cert-v01@openssh.com': 'ECDSA-CERT',
    'ecdsa-sha2-nistp521-cert-v01@openssh.com': 'ECDSA-CERT',
    'ssh-rsa': 'RSA',
    'rsa-sha2-256': 'RSA',
    'rsa-sha2-512': 'RSA',
    'ssh-rsa-cert-v01@openssh.com': 'RSA-CERT',
    'sk-ssh-ed25519@openssh.com': 'ED25519-SK',
    'sk-ecdsa-sha2-nistp256@openssh.com': 'ECDSA-SK',
    'ssh-dss': 'DSA',
};

export type AddressFamily = 'inet' | 'inet6';

/** A global address of a physical or routable interface, as shown in the menu. */
export interface Address {
    iface: string;
    kind: string;
    ip: string;
    family: AddressFamily;
    /** Set by prioritizeAddresses() when the interface carries a default route. */
    defaultRoute?: boolean;
}

/** An address whose interface carries the default route, moved to the front. */
export interface PrioritizedAddress extends Address {
    defaultRoute: boolean;
}

/** One copyable `ssh` command row. */
export interface ConnectionCommand {
    label: string;
    cmd: string;
}

export interface BuildCommandsOptions {
    user: string;
    host: string;
    port?: number;
    addresses?: readonly Address[];
    mdnsActive?: boolean;
    showMdns?: boolean;
    mdnsLabel?: string;
}

/** One row of the peer list: a peer IP and how many sessions it holds. */
export interface PeerEntry {
    ip: string;
    count: number;
}

export interface PeerSummary {
    total: number;
    uniquePeers: number;
    entries: PeerEntry[];
    displayList: string[];
}

/** The fields of the SSH status that decide whether the menu must be rebuilt. */
export interface StateKeyInput {
    installed: boolean;
    systemdAvailable: boolean;
    active: boolean;
    ipMissing: boolean;
    user: string;
    host: string;
    port: number;
    ports: readonly number[];
    addresses: readonly Address[];
    fingerprint: string;
    peers: readonly string[];
    mdnsActive: boolean;
}

/** Crypto primitives injected so this module stays free of gi:// imports. */
export interface CryptoHelpers {
    base64Decode: (text: string) => Uint8Array;
    sha256Hex: (bytes: Uint8Array) => string;
    base64Encode: (bytes: Uint8Array) => string;
}

/** The subset of a GLib.Variant a{sv} dictionary that pickVariantDict() needs. */
export interface VariantDictLike {
    lookup_value(name: string, type: null): {recursiveUnpack(): unknown} | null;
}

/** One entry of `ip -j addr show up`; every field is checked before use. */
interface IpLink {
    ifname?: unknown;
    addr_info?: unknown;
}

/** One entry of a link's addr_info array; every field is checked before use. */
interface IpAddrInfo {
    family?: unknown;
    scope?: unknown;
    local?: unknown;
    deprecated?: unknown;
    tentative?: unknown;
}

/**
 * Returns true for loopback and virtual container/tunnel bridge interfaces
 * that are not useful targets for inbound SSH connections.
 */
export function isVirtualInterface(ifname: string): boolean {
    if (!ifname || ifname === 'lo')
        return true;
    return VIRTUAL_IFACE_PREFIXES.some(prefix => ifname.startsWith(prefix));
}

/**
 * Classifies a network interface name into a human-friendly category.
 * USB (enx/usb/rndis) is checked before generic predictable Ethernet (en*).
 */
export function classifyInterface(ifname: string): string {
    if (ifname.startsWith('tailscale'))
        return 'Tailscale';
    if (ifname.startsWith('zt'))
        return 'ZeroTier';
    if (VPN_PREFIXES.some(prefix => ifname.startsWith(prefix)))
        return 'VPN';
    if (ifname.startsWith('enx') || ifname.startsWith('usb') || ifname.startsWith('rndis'))
        return 'USB';
    if (ifname.startsWith('en') || ifname.startsWith('eth'))
        return 'LAN';
    if (ifname.startsWith('wl') || ifname.startsWith('wlan'))
        return 'Wi-Fi';
    return ifname;
}

/**
 * Parses JSON output from `ip -j addr show up` and returns sorted global addresses.
 */
export function parseIpAddresses(jsonText: string, {includeIpv6 = false}: {includeIpv6?: boolean} = {}): Address[] {
    if (!jsonText || !jsonText.trim())
        return [];

    let parsed: unknown;
    try {
        parsed = JSON.parse(jsonText);
    } catch {
        return [];
    }
    if (!Array.isArray(parsed))
        return [];

    const seen = new Set<string>();
    const out: Address[] = [];
    const links = parsed as IpLink[];

    for (const link of links) {
        const name = typeof link.ifname === 'string' ? link.ifname : '';
        if (isVirtualInterface(name))
            continue;
        if (!Array.isArray(link.addr_info))
            continue;

        const addrInfos = link.addr_info as IpAddrInfo[];
        const kind = classifyInterface(name);
        for (const addr of addrInfos) {
            const family = addr.family;
            if (family !== 'inet' && family !== 'inet6')
                continue;
            if (family === 'inet6' && !includeIpv6)
                continue;
            if (addr.scope !== 'global' || typeof addr.local !== 'string' || !addr.local)
                continue;
            if (addr.deprecated || addr.tentative)
                continue;

            const ip = addr.local;
            if (family === 'inet6' && ip.toLowerCase().startsWith('fe80:'))
                continue;

            const dedupKey = `${name}\0${ip}`;
            if (seen.has(dedupKey))
                continue;
            seen.add(dedupKey);

            out.push({iface: name, kind, ip, family});
        }
    }

    out.sort((a, b) => {
        const ka = KIND_ORDER[a.kind] ?? 9;
        const kb = KIND_ORDER[b.kind] ?? 9;
        if (ka !== kb)
            return ka - kb;
        if (a.family !== b.family)
            return a.family === 'inet' ? -1 : 1;
        if (a.iface !== b.iface)
            return a.iface < b.iface ? -1 : 1;
        return a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0;
    });

    return out;
}

/**
 * Converts a POSIX filename glob (supporting *, ?, and [...]) into a RegExp.
 */
export function globToRegExp(glob: string): RegExp {
    let re = '^';
    for (let i = 0; i < glob.length; i++) {
        const ch = glob[i];
        if (ch === '*') {
            re += '.*';
        } else if (ch === '?') {
            re += '.';
        } else if (ch === '[') {
            const end = glob.indexOf(']', i + 1);
            if (end > i + 1) {
                let cls = glob.slice(i + 1, end);
                if (cls.startsWith('!'))
                    cls = `^${cls.slice(1)}`;
                re += `[${cls}]`;
                i = end;
            } else {
                re += '\\[';
            }
        } else {
            re += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        }
    }
    re += '$';
    return new RegExp(re);
}

function normalizePosixPath(p: string): string {
    const parts: string[] = [];
    for (const seg of p.split('/')) {
        if (!seg || seg === '.')
            continue;
        if (seg === '..')
            parts.pop();
        else
            parts.push(seg);
    }
    return `/${parts.join('/')}`;
}

function stripConfigComment(line: string): string {
    let quote: string | null = null;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (quote) {
            if (ch === quote)
                quote = null;
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === '#') {
            return line.slice(0, i);
        }
    }
    return line;
}

function tokenizeConfigLine(rawLine: string): string[] {
    const clean = stripConfigComment(rawLine).trim();
    if (!clean)
        return [];

    const tokens: string[] = [];
    let current = '';
    let quote: string | null = null;

    for (let i = 0; i < clean.length; i++) {
        const ch = clean[i];
        if (quote) {
            if (ch === quote)
                quote = null;
            else
                current += ch;
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (/\s/.test(ch) || ch === '=') {
            // sshd_config allows one `=` between keyword and value, with optional whitespace.
            if (current) {
                tokens.push(current);
                current = '';
            }
        } else {
            current += ch;
        }
    }
    if (current)
        tokens.push(current);
    return tokens;
}

/**
 * Recursively resolves listening TCP ports from OpenSSH server config files.
 * Follows `Include` directives (relative paths resolved under /etc/ssh) and
 * ignores conditional `Match` sections. Falls back to [22] when none found.
 */
export async function resolveSshdPorts(
    readFileFn: (path: string) => Promise<string | null>,
    listDirFn: (path: string) => Promise<string[]>,
    mainPath = '/etc/ssh/sshd_config',
): Promise<number[]> {
    const ports: number[] = [];
    const seenPorts = new Set<number>();
    const visited = new Set<string>();
    const maxDepth = 8;

    async function expandIncludePattern(pattern: string): Promise<string[]> {
        const abs = pattern.startsWith('/') ? pattern : `/etc/ssh/${pattern}`;
        const slashIdx = abs.lastIndexOf('/');
        const dir = slashIdx > 0 ? abs.slice(0, slashIdx) : '/';
        const base = slashIdx >= 0 ? abs.slice(slashIdx + 1) : abs;

        if (!/[*?[]/.test(base))
            return [normalizePosixPath(abs)];

        let entries: string[] = [];
        try {
            entries = await listDirFn(dir);
        } catch {
            return [];
        }
        if (!Array.isArray(entries))
            return [];

        const rx = globToRegExp(base);
        return entries
            .filter(name => !name.startsWith('.') || base.startsWith('.'))
            .filter(name => rx.test(name))
            .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
            .map(name => normalizePosixPath(`${dir}/${name}`));
    }

    async function parseFile(filePath: string, depth: number): Promise<void> {
        if (depth > maxDepth)
            return;
        const norm = normalizePosixPath(filePath);
        if (visited.has(norm))
            return;
        visited.add(norm);

        let content: string | null;
        try {
            content = await readFileFn(norm);
        } catch {
            return;
        }
        if (typeof content !== 'string' || !content)
            return;

        for (const rawLine of content.split(/\r?\n/)) {
            const tokens = tokenizeConfigLine(rawLine);
            if (tokens.length === 0)
                continue;

            const keyword = tokens[0].toLowerCase();
            if (keyword === 'match')
                break;

            if (keyword === 'port' && tokens[1]) {
                const parsed = Number.parseInt(tokens[1], 10);
                if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535 && !seenPorts.has(parsed)) {
                    seenPorts.add(parsed);
                    ports.push(parsed);
                }
            } else if (keyword === 'include') {
                for (const pat of tokens.slice(1)) {
                    const targets = await expandIncludePattern(pat);
                    for (const target of targets)
                        await parseFile(target, depth + 1);
                }
            }
        }
    }

    await parseFile(mainPath, 0);
    return ports.length > 0 ? ports : [22];
}

/**
 * Extracts valid listening TCP ports from systemd Socket `Listen` tuples `a(ss)`.
 */
export function parseSocketListenPorts(listenEntries: unknown): number[] {
    if (!Array.isArray(listenEntries))
        return [];

    const seen = new Set<number>();
    const ports: number[] = [];

    for (const entry of listenEntries) {
        if (!Array.isArray(entry) || entry.length < 2)
            continue;
        const [kind, address] = entry as unknown[];
        if (kind !== 'Stream' || typeof address !== 'string')
            continue;

        let portNum = NaN;
        if (/^\d+$/.test(address.trim())) {
            portNum = Number.parseInt(address.trim(), 10);
        } else {
            const match = address.trim().match(/:(\d+)$/);
            if (match)
                portNum = Number.parseInt(match[1], 10);
        }

        if (Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 && !seen.has(portNum)) {
            seen.add(portNum);
            ports.push(portNum);
        }
    }

    return ports;
}

// RFC 5952: lowercase, no leading zeros, longest run of two or more zero groups as `::`.
export function formatIpv6(bytes: Uint8Array): string {
    const groups: number[] = [];
    for (let i = 0; i < 16; i += 2)
        groups.push((bytes[i] << 8) | bytes[i + 1]);

    let bestStart = -1;
    let bestLen = 0;
    for (let i = 0; i < 8;) {
        if (groups[i] !== 0) {
            i++;
            continue;
        }
        let end = i;
        while (end < 8 && groups[end] === 0)
            end++;
        if (end - i > bestLen) {
            bestStart = i;
            bestLen = end - i;
        }
        i = end;
    }

    const hex = groups.map(group => group.toString(16));
    if (bestLen < 2)
        return hex.join(':');
    return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLen).join(':')}`;
}

// /proc/net/tcp* stores each 32-bit word of an address in little-endian byte order.
export function decodeProcNetAddress(hex: string): string {
    if (!/^[0-9A-Fa-f]{8}$/.test(hex) && !/^[0-9A-Fa-f]{32}$/.test(hex))
        return '';

    const bytes: number[] = [];
    for (let i = 0; i < hex.length; i += 8) {
        const word = Number.parseInt(hex.slice(i, i + 8), 16);
        bytes.push(word & 0xff, (word >>> 8) & 0xff, (word >>> 16) & 0xff, (word >>> 24) & 0xff);
    }

    if (bytes.length === 4)
        return bytes.join('.');

    // IPv4-mapped IPv6 (::ffff:a.b.c.d) is reported as plain IPv4.
    if (bytes.slice(0, 10).every(byte => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff)
        return bytes.slice(12).join('.');

    return formatIpv6(Uint8Array.from(bytes));
}

/**
 * Parses `/proc/net/tcp` or `/proc/net/tcp6` and returns peer IPs of ESTABLISHED
 * sockets whose local port is one of the SSH server ports.
 */
export function parseProcNetTcpPeers(text: string | null, ports: number[] | null): string[] {
    if (!text || !text.trim())
        return [];

    const portSet = new Set(
        (Array.isArray(ports) && ports.length > 0 ? ports : [22])
            .map(Number)
            .filter(p => Number.isInteger(p) && p >= 1 && p <= 65535),
    );
    if (portSet.size === 0)
        portSet.add(22);

    const peers: string[] = [];
    for (const rawLine of text.split(/\r?\n/)) {
        const cols = rawLine.trim().split(/\s+/);
        if (cols.length < 4)
            continue;
        // sl local_address rem_address st ...; state 01 is ESTABLISHED.
        if (cols[3] !== '01')
            continue;

        const local = cols[1].split(':');
        if (local.length !== 2 || !/^[0-9A-Fa-f]{1,4}$/.test(local[1]))
            continue;
        if (!portSet.has(Number.parseInt(local[1], 16)))
            continue;

        const remote = cols[2].split(':');
        if (remote.length !== 2)
            continue;
        const ip = decodeProcNetAddress(remote[0]);
        if (ip)
            peers.push(ip);
    }

    return peers;
}

/**
 * Converts a lowercase/uppercase hex digest string into a Uint8Array.
 */
export function hexToBytes(hex: string): Uint8Array {
    const clean = hex.trim();
    if (clean.length % 2 !== 0 || !/^[0-9A-Fa-f]*$/.test(clean))
        throw new Error(`Invalid hex string: ${hex}`);
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < clean.length; i += 2)
        out[i / 2] = Number.parseInt(clean.slice(i, i + 2), 16);
    return out;
}

/**
 * Formats an OpenSSH `.pub` file into `SHA256:<base64> (<ALGO>)`,
 * matching `ssh-keygen -lf` without spawning any external process.
 */
export function formatHostKeyFingerprint(pubContent: string | null, {base64Decode, sha256Hex, base64Encode}: CryptoHelpers): string {
    if (!pubContent || typeof pubContent !== 'string')
        return '';

    for (const rawLine of pubContent.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#'))
            continue;

        const parts = line.split(/\s+/);
        if (parts.length < 2)
            continue;

        const [keyType, keyBase64] = parts;
        const rawBytes = base64Decode(keyBase64);
        if (!rawBytes || rawBytes.length === 0)
            continue;

        const hexDigest = sha256Hex(rawBytes);
        const digestBytes = hexToBytes(hexDigest);
        const b64Digest = base64Encode(digestBytes).replace(/=+$/, '');
        const algoLabel = KEY_TYPE_LABELS[keyType] ?? keyType.toUpperCase();
        return `SHA256:${b64Digest} (${algoLabel})`;
    }

    return '';
}

/**
 * Parses `/proc/net/route` into the interface names that carry a default route,
 * lowest metric first. A default route has Destination and Mask 00000000 and the
 * RTF_UP flag set.
 */
export function parseProcNetRouteDefaults(text: string | null): string[] {
    if (!text || !text.trim())
        return [];

    const candidates: {iface: string; metric: number; index: number}[] = [];
    text.split(/\r?\n/).forEach((rawLine, index) => {
        const cols = rawLine.trim().split(/\s+/);
        if (cols.length < 8)
            return;
        const [iface, destination, , flags, , , metric, mask] = cols;
        if (destination !== '00000000' || mask !== '00000000')
            return;
        if (!/^[0-9A-Fa-f]+$/.test(flags) || !/^\d+$/.test(metric))
            return;
        if ((Number.parseInt(flags, 16) & 0x1) === 0)
            return;
        candidates.push({iface, metric: Number.parseInt(metric, 10), index});
    });
    candidates.sort((a, b) => a.metric - b.metric || a.index - b.index);

    const out: string[] = [];
    for (const {iface} of candidates) {
        if (!out.includes(iface))
            out.push(iface);
    }
    return out;
}

/**
 * Parses `/proc/net/ipv6_route` into the interface names that carry an IPv6 default route,
 * lowest metric first. A default route has an all-zero destination and prefix length 00;
 * the metric is hexadecimal. A missing file (IPv6 disabled) means no default routes.
 */
export function parseProcNetIpv6RouteDefaults(text: string | null): string[] {
    if (!text || !text.trim())
        return [];

    const candidates: {iface: string; metric: number; index: number}[] = [];
    text.split(/\r?\n/).forEach((rawLine, index) => {
        const cols = rawLine.trim().split(/\s+/);
        if (cols.length < 10)
            return;
        const [destination, prefixLength, , , , metric, , , flags, iface] = cols;
        if (destination !== '00000000000000000000000000000000' || prefixLength !== '00')
            return;
        if (!/^[0-9A-Fa-f]+$/.test(flags) || !/^[0-9A-Fa-f]+$/.test(metric))
            return;
        if ((Number.parseInt(flags, 16) & 0x1) === 0)
            return;
        candidates.push({iface, metric: Number.parseInt(metric, 16), index});
    });
    candidates.sort((a, b) => a.metric - b.metric || a.index - b.index);

    const out: string[] = [];
    for (const {iface} of candidates) {
        if (!out.includes(iface))
            out.push(iface);
    }
    return out;
}

/**
 * Moves addresses of interfaces that carry a default route to the front (in route-metric
 * order) and flags them with `defaultRoute: true`. Everything else keeps its order.
 */
export function prioritizeAddresses(addresses: readonly Address[], defaultIfaces: readonly string[] = []): PrioritizedAddress[] {
    const rankOf = (addr: Address): number => {
        const i = defaultIfaces.indexOf(addr.iface);
        return i === -1 ? defaultIfaces.length : i;
    };
    return addresses
        .map((addr, index) => ({addr, index, rank: rankOf(addr)}))
        .sort((a, b) => a.rank - b.rank || a.index - b.index)
        .map(({addr, rank}) => ({...addr, defaultRoute: rank < defaultIfaces.length}));
}

// Which commands go first in the menu: the address a client on the same network most
// likely reaches (the default-route interface), then the one that works from anywhere
// (Tailscale), then the name that survives DHCP changes (mDNS). The rest keep the
// interface order from parseIpAddresses.
function commandRank(addr: Address): number {
    const ipv4 = addr.family !== 'inet6';
    if (addr.defaultRoute && ipv4)
        return 0;
    if (addr.kind === 'Tailscale' && ipv4)
        return 1;
    return 3;
}
const MDNS_RANK = 2;

/**
 * Builds copyable `ssh` commands for detected network addresses and optional mDNS,
 * most useful first (see commandRank).
 */
export function buildConnectionCommands({
    user,
    host,
    port = 22,
    addresses = [],
    mdnsActive = false,
    showMdns = true,
    mdnsLabel = 'mDNS (local network)',
}: BuildCommandsOptions): ConnectionCommand[] {
    const popt = port && port !== 22 ? `-p ${port} ` : '';
    const ranked = addresses.map(addr => ({
        rank: commandRank(addr),
        label: `${addr.kind} · ${addr.iface}`,
        cmd: `ssh ${popt}${user}@${addr.ip}`,
    }));

    if (showMdns && mdnsActive && host) {
        const fqdn = host.endsWith('.local') ? host : `${host}.local`;
        ranked.push({
            rank: MDNS_RANK,
            label: mdnsLabel,
            cmd: `ssh ${popt}${user}@${fqdn}`,
        });
    }

    return ranked
        .map((c, index) => ({...c, index}))
        .sort((a, b) => a.rank - b.rank || a.index - b.index)
        .map(({label, cmd}) => ({label, cmd}));
}

/**
 * Most copyable commands shown directly in the menu; the rest fold behind an expander.
 */
export const MAX_VISIBLE_COMMANDS = 3;

/**
 * Most peer rows shown directly in the menu; the rest fold behind an expander.
 */
export const MAX_VISIBLE_PEERS = 4;

/**
 * Splits menu rows into those shown directly and those folded behind a "N more" expander.
 * Folding a single row would only swap it for an expander row of the same height, so a
 * list that is one row over the limit is shown whole.
 */
export function splitOverflow<T>(items: readonly T[], maxVisible: number): {visible: T[]; hidden: T[]} {
    const limit = Math.max(1, maxVisible);
    if (items.length <= limit + 1)
        return {visible: items.slice(), hidden: []};
    return {visible: items.slice(0, limit), hidden: items.slice(limit)};
}

const ipCollator = new Intl.Collator('en', {numeric: true});

/**
 * Compares peer addresses the way the menu orders them: numeric IP order, so
 * `192.168.1.9` comes before `192.168.1.10`.
 */
export function comparePeerAddresses(a: string, b: string): number {
    return ipCollator.compare(a, b);
}

/**
 * Groups duplicate peer IPs. `entries` is sorted by address so menu rows do not jump
 * around between refreshes; `displayList` holds the matching row texts.
 */
export function summarizePeers(peers: readonly string[]): PeerSummary {
    const counts = new Map<string, number>();
    for (const ip of peers)
        counts.set(ip, (counts.get(ip) ?? 0) + 1);

    const entries = [...counts.entries()]
        .map(([ip, count]) => ({ip, count}))
        .sort((a, b) => comparePeerAddresses(a.ip, b.ip));

    return {
        total: peers.length,
        uniquePeers: counts.size,
        entries,
        displayList: entries.map(({ip, count}) => (count > 1 ? `${ip} (×${count})` : ip)),
    };
}

/**
 * Builds a cheap change key for the menu state: scalar fields plus the (already sorted)
 * peers, instead of JSON.stringify() of the whole state on every refresh.
 */
export function buildStateKey(st: StateKeyInput): string {
    return [
        st.installed ? '1' : '0',
        st.systemdAvailable ? '1' : '0',
        st.active ? '1' : '0',
        st.ipMissing ? '1' : '0',
        st.user,
        st.host,
        String(st.port),
        st.ports.join(','),
        st.addresses.map(a => `${a.iface},${a.ip},${a.family},${a.defaultRoute ? 1 : 0}`).join(';'),
        st.fingerprint,
        st.peers.join(','),
        st.mdnsActive ? '1' : '0',
    ].join('\n');
}

/**
 * Returns true if an error represents a user dismissing or cancelling a Polkit/D-Bus prompt.
 */
export function isAuthCancelledError(err: unknown): boolean {
    if (!err)
        return false;
    const name = typeof err === 'object' && 'name' in err ? err.name : undefined;
    const message = typeof err === 'object' && 'message' in err ? err.message : undefined;
    const msg = `${name ?? ''} ${message ?? err}`;
    return /cancel|dismiss|InteractionWasCancelled|Authorization could not be obtained|interactive authentication/i.test(msg);
}

/**
 * Unpack only the named entries of an `a{sv}` GLib.Variant dictionary (e.g. a D-Bus `GetAll` reply).
 * Unpacking the whole dictionary would convert every property, including systemd/logind uint64 values
 * such as `JobTimeoutUSec` = UINT64_MAX, to JS numbers, and GJS logs a precision warning for each one
 * on every poll. Missing names are left out of the result.
 */
export function pickVariantDict(dict: VariantDictLike, names: readonly string[]): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const name of names) {
        const value = dict.lookup_value(name, null);
        if (value !== null)
            out[name] = value.recursiveUnpack();
    }
    return out;
}
