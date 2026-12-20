import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';

import {
    MAX_VISIBLE_COMMANDS,
    MAX_VISIBLE_PEERS,
    buildConnectionCommands,
    classifyInterface,
    formatHostKeyFingerprint,
    globToRegExp,
    isAuthCancelledError,
    isVirtualInterface,
    parseIpAddresses,
    parseProcNetRouteDefaults,
    parseProcNetTcpPeers,
    parseSocketListenPorts,
    pickVariantDict,
    prioritizeAddresses,
    resolveSshdPorts,
    splitOverflow,
    summarizePeers,
    type Address,
    type CryptoHelpers,
} from '../src/lib/parsers.ts';

test('isVirtualInterface identifies loopback and virtual/container bridges', () => {
    for (const v of [
        '',
        'lo',
        'docker0',
        'podman0',
        'veth1a2b3c',
        'virbr0',
        'br-9f8e7d6c',
        'cni-podman0',
        'lxcbr0',
        'lxdbr0',
        'incusbr0',
        'flannel.1',
        'cali1234',
        'kube-ipvs0',
        'waydroid0',
        'dummy0',
        'sit0',
        'gre0',
    ])
        assert.equal(isVirtualInterface(v), true, `expected ${v} to be virtual`);

    for (const p of ['eth0', 'enp0s3', 'eno1', 'enx001122334455', 'wlan0', 'wlp2s0', 'tailscale0', 'wg0', 'zt0'])
        assert.equal(isVirtualInterface(p), false, `expected ${p} to be physical/routable`);
});

test('classifyInterface prioritizes USB enx before generic en* LAN', () => {
    assert.equal(classifyInterface('enx00e04c680123'), 'USB');
    assert.equal(classifyInterface('usb0'), 'USB');
    assert.equal(classifyInterface('rndis0'), 'USB');
    assert.equal(classifyInterface('enp0s3'), 'LAN');
    assert.equal(classifyInterface('eno1'), 'LAN');
    assert.equal(classifyInterface('eth0'), 'LAN');
    assert.equal(classifyInterface('wlan0'), 'Wi-Fi');
    assert.equal(classifyInterface('wlp3s0'), 'Wi-Fi');
    assert.equal(classifyInterface('tailscale0'), 'Tailscale');
    assert.equal(classifyInterface('ztabcdef'), 'ZeroTier');
    assert.equal(classifyInterface('wg0'), 'VPN');
    assert.equal(classifyInterface('tun0'), 'VPN');
    assert.equal(classifyInterface('mullvad-wg0'), 'VPN');
    assert.equal(classifyInterface('customif0'), 'customif0');
});

test('parseIpAddresses sorts by priority, filters virtual/deprecated, handles IPv6 toggle', () => {
    const sample = JSON.stringify([
        {ifname: 'lo', addr_info: [{family: 'inet', scope: 'host', local: '127.0.0.1'}]},
        {ifname: 'docker0', addr_info: [{family: 'inet', scope: 'global', local: '172.17.0.1'}]},
        {ifname: 'tailscale0', addr_info: [{family: 'inet', scope: 'global', local: '100.64.0.12'}]},
        {ifname: 'enx00112233', addr_info: [{family: 'inet', scope: 'global', local: '192.168.42.10'}]},
        {
            ifname: 'wlp2s0',
            addr_info: [
                {family: 'inet', scope: 'global', local: '192.168.1.50'},
                {family: 'inet', scope: 'global', local: '192.168.1.99', deprecated: true},
                {family: 'inet6', scope: 'link', local: 'fe80::1'},
                {family: 'inet6', scope: 'global', local: '2001:db8::50'},
                {family: 'inet6', scope: 'global', local: '2001:db8::99', tentative: true},
            ],
        },
        {ifname: 'enp0s3', addr_info: [{family: 'inet', scope: 'global', local: '10.0.2.15'}]},
    ]);

    const ipv4Only = parseIpAddresses(sample, {includeIpv6: false});
    assert.deepEqual(ipv4Only, [
        {iface: 'enp0s3', kind: 'LAN', ip: '10.0.2.15', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '192.168.1.50', family: 'inet'},
        {iface: 'enx00112233', kind: 'USB', ip: '192.168.42.10', family: 'inet'},
        {iface: 'tailscale0', kind: 'Tailscale', ip: '100.64.0.12', family: 'inet'},
    ]);

    const withIpv6 = parseIpAddresses(sample, {includeIpv6: true});
    assert.deepEqual(withIpv6, [
        {iface: 'enp0s3', kind: 'LAN', ip: '10.0.2.15', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '192.168.1.50', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '2001:db8::50', family: 'inet6'},
        {iface: 'enx00112233', kind: 'USB', ip: '192.168.42.10', family: 'inet'},
        {iface: 'tailscale0', kind: 'Tailscale', ip: '100.64.0.12', family: 'inet'},
    ]);

    assert.deepEqual(parseIpAddresses('not-json'), []);
    assert.deepEqual(parseIpAddresses(''), []);
});

test('globToRegExp matches filenames cleanly', () => {
    const rx = globToRegExp('*.conf');
    assert.equal(rx.test('50-custom.conf'), true);
    assert.equal(rx.test('50-custom.bak'), false);
    assert.equal(globToRegExp('[0-9]?.conf').test('1a.conf'), true);
    assert.equal(globToRegExp('[0-9]?.conf').test('aa.conf'), false);
});

test('resolveSshdPorts follows Include globs lexicographically, stops at Match, handles cycles', async () => {
    const files = new Map<string, string>([
        [
            '/etc/ssh/sshd_config',
            [
                '#Port 22',
                'Include /etc/ssh/sshd_config.d/*.conf',
                'Include sshd_config.d/extra.cfg',
                'Match User backup',
                '  Port 9999',
            ].join('\n'),
        ],
        ['/etc/ssh/sshd_config.d/20-second.conf', 'Port 2222\n'],
        ['/etc/ssh/sshd_config.d/10-first.conf', 'Port=2200\nInclude /etc/ssh/sshd_config\n'],
        ['/etc/ssh/sshd_config.d/readme.txt', 'Port 8888\n'],
        ['/etc/ssh/sshd_config.d/extra.cfg', 'Port 2222\nPort 2244\n'],
    ]);
    const dirs = new Map<string, string[]>([
        ['/etc/ssh/sshd_config.d', ['20-second.conf', 'readme.txt', '10-first.conf', 'extra.cfg']],
    ]);

    const ports = await resolveSshdPorts(
        async p => files.get(p) ?? null,
        async d => dirs.get(d) ?? [],
    );
    assert.deepEqual(ports, [2200, 2222, 2244]);

    const emptyPorts = await resolveSshdPorts(async () => null, async () => []);
    assert.deepEqual(emptyPorts, [22]);
});

test('parseSocketListenPorts extracts TCP stream ports from systemd Socket Listen tuples', () => {
    const parsed = parseSocketListenPorts([
        ['Stream', '[::]:2222'],
        ['Stream', '0.0.0.0:2222'],
        ['Stream', '2200'],
        ['Datagram', '127.0.0.1:9999'],
    ]);
    assert.deepEqual(parsed, [2222, 2200]);
    assert.deepEqual(parseSocketListenPorts(null), []);
});

test('parseProcNetTcpPeers reads established peers from /proc/net/tcp{,6}', () => {
    const header = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode';
    const tcp = [
        header,
        // 127.0.0.1:22 <- 10.0.0.2:40000, ESTABLISHED
        '   0: 0100007F:0016 0200000A:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 100 0 0 10 0',
        // 0.0.0.0:22 listening (state 0A), no peer
        '   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0000000000000000 100 0 0 10 0',
        // 127.0.0.1:8080 <- 10.0.0.2:54321, ESTABLISHED but not an SSH port
        '   2: 0100007F:1F90 0200000A:D431 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0000000000000000 100 0 0 10 0',
        // malformed: no state column
        '   3: 0100007F:0016',
    ].join('\n');
    assert.deepEqual(parseProcNetTcpPeers(tcp, [22]), ['10.0.0.2']);

    const tcp6 = [
        header,
        // [::]:22 <- [2001:db8::5]:54321, ESTABLISHED
        '   0: 00000000000000000000000000000000:0016 B80D0120000000000000000005000000:D431 01 00000000:00000000 00:00000000 00000000  1000        0 4 1 0000000000000000 100 0 0 10 0',
        // [::]:22 <- [::ffff:192.168.1.10]:40000, ESTABLISHED
        '   1: 00000000000000000000000000000000:0016 0000000000000000FFFF00000A01A8C0:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 5 1 0000000000000000 100 0 0 10 0',
    ].join('\n');
    assert.deepEqual(parseProcNetTcpPeers(tcp6, [22]), ['2001:db8::5', '192.168.1.10']);

    assert.deepEqual(parseProcNetTcpPeers('', [22]), []);
    assert.deepEqual(parseProcNetTcpPeers(header, [22]), []);

    // Custom port 2222 (0x08AE) only: the port-22 socket is ignored.
    const custom = [
        header,
        '   0: 0100007F:08AE 0200000A:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 6 1 0000000000000000 100 0 0 10 0',
        '   1: 0100007F:0016 0300000A:D431 01 00000000:00000000 00:00000000 00000000  1000        0 7 1 0000000000000000 100 0 0 10 0',
    ].join('\n');
    assert.deepEqual(parseProcNetTcpPeers(custom, [2222]), ['10.0.0.2']);
});

test('formatHostKeyFingerprint computes exact OpenSSH SHA256 fingerprint', () => {
    const cryptoHelpers: CryptoHelpers = {
        base64Decode: b64 => Uint8Array.from(Buffer.from(b64, 'base64')),
        sha256Hex: bytes => createHash('sha256').update(bytes).digest('hex'),
        base64Encode: bytes => Buffer.from(bytes).toString('base64'),
    };

    const keyBytes = randomBytes(51);
    const pubLine = `ssh-ed25519 ${keyBytes.toString('base64')} test@host\n`;
    const expectedHash = createHash('sha256').update(keyBytes).digest('base64').replace(/=+$/, '');
    assert.equal(formatHostKeyFingerprint(pubLine, cryptoHelpers), `SHA256:${expectedHash} (ED25519)`);

    // Cross-check against real ssh-keygen binary when present
    if (spawnSync('ssh-keygen', ['-V'], {stdio: 'ignore'}).status === 0) {
        const tmpDir = mkdtempSync(join(tmpdir(), 'ssh-qt-test-'));
        try {
            const keyPath = join(tmpDir, 'id_ed25519');
            const gen = spawnSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-q', '-f', keyPath]);
            assert.equal(gen.status, 0);

            const pubContent = readFileSync(`${keyPath}.pub`, 'utf8');
            const lf = spawnSync('ssh-keygen', ['-lf', `${keyPath}.pub`], {encoding: 'utf8'});
            assert.equal(lf.status, 0);
            const parts = lf.stdout.trim().split(/\s+/);
            const expectedFromCli = `${parts[1]} ${parts[parts.length - 1]}`;

            assert.equal(formatHostKeyFingerprint(pubContent, cryptoHelpers), expectedFromCli);
        } finally {
            rmSync(tmpDir, {recursive: true, force: true});
        }
    }
});

test('buildConnectionCommands, summarizePeers, and isAuthCancelledError work as expected', () => {
    const cmds = buildConnectionCommands({
        user: 'alice',
        host: 'workstation',
        port: 2222,
        addresses: [{iface: 'enp0s3', kind: 'LAN', ip: '192.168.1.20', family: 'inet', defaultRoute: true}],
        mdnsActive: true,
        showMdns: true,
        mdnsLabel: 'mDNS (local network)',
    });
    assert.deepEqual(cmds, [
        {label: 'LAN · enp0s3', cmd: 'ssh -p 2222 alice@192.168.1.20'},
        {label: 'mDNS (local network)', cmd: 'ssh -p 2222 alice@workstation.local'},
    ]);

    assert.deepEqual(summarizePeers(['10.0.2.3', '10.0.2.2', '10.0.2.2']), {
        total: 3,
        uniquePeers: 2,
        entries: [{ip: '10.0.2.2', count: 2}, {ip: '10.0.2.3', count: 1}],
        displayList: ['10.0.2.2 (×2)', '10.0.2.3'],
    });

    assert.equal(isAuthCancelledError(new Error('GDBus.Error:org.freedesktop.PolicyKit1.Error.Failed: Authorization cancelled')), true);
    assert.equal(isAuthCancelledError(new Error('Authentication dialog was dismissed')), true);
    assert.equal(isAuthCancelledError(new Error('Unit ssh.service failed to start')), false);
});

test('pickVariantDict unpacks only the requested properties', () => {
    const entries: Record<string, unknown> = {
        ActiveState: 'active',
        Id: 'ssh.service',
        // systemd reports "infinity" as UINT64_MAX; unpacking it is what made GJS warn on every poll
        JobTimeoutUSec: 18446744073709551615n,
    };
    const unpacked: string[] = [];
    const dict = {
        lookup_value(name: string, type: null) {
            assert.equal(type, null);
            if (!(name in entries))
                return null;
            return {recursiveUnpack: () => (unpacked.push(name), entries[name])};
        },
    };
    assert.deepEqual(pickVariantDict(dict, ['ActiveState', 'Id', 'Missing']), {ActiveState: 'active', Id: 'ssh.service'});
    assert.deepEqual(unpacked, ['ActiveState', 'Id']);
    assert.deepEqual(pickVariantDict(dict, []), {});
});

test('parseProcNetRouteDefaults orders by metric and skips non-default or down routes', () => {
    const header = 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT';
    const routes = [
        header,
        // default via 192.168.1.1 on wlp5s0, metric 600
        'wlp5s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0',
        // 192.168.1.0/24 on wlp5s0, not a default route
        'wlp5s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0',
        // default on tun0 without RTF_UP (Flags 0002)
        'tun0\t00000000\t0100000A\t0002\t0\t0\t50\t00000000\t0\t0\t0',
        // default via 192.168.1.1 on enp4s0, metric 100
        'enp4s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0',
        // duplicate default on enp4s0 with a worse metric
        'enp4s0\t00000000\t0101A8C0\t0003\t0\t0\t700\t00000000\t0\t0\t0',
    ].join('\n');
    assert.deepEqual(parseProcNetRouteDefaults(routes), ['enp4s0', 'wlp5s0']);
    assert.deepEqual(parseProcNetRouteDefaults(header), []);
    assert.deepEqual(parseProcNetRouteDefaults(''), []);
});

test('prioritizeAddresses puts default-route interfaces first and flags them', () => {
    const addresses: Address[] = [
        {iface: 'enp0s3', kind: 'LAN', ip: '10.0.2.15', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '192.168.1.50', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '2001:db8::50', family: 'inet6'},
        {iface: 'tailscale0', kind: 'Tailscale', ip: '100.64.0.12', family: 'inet'},
    ];
    assert.deepEqual(prioritizeAddresses(addresses, ['wlp2s0']), [
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '192.168.1.50', family: 'inet', defaultRoute: true},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '2001:db8::50', family: 'inet6', defaultRoute: true},
        {iface: 'enp0s3', kind: 'LAN', ip: '10.0.2.15', family: 'inet', defaultRoute: false},
        {iface: 'tailscale0', kind: 'Tailscale', ip: '100.64.0.12', family: 'inet', defaultRoute: false},
    ]);
    assert.deepEqual(
        prioritizeAddresses(addresses, []).map(a => a.ip),
        addresses.map(a => a.ip),
        'no default route keeps the interface order',
    );
    assert.equal(addresses[0].defaultRoute, undefined, 'input objects are not modified');
});

test('buildConnectionCommands lists default route, Tailscale and mDNS first', () => {
    const addresses = prioritizeAddresses([
        {iface: 'enp0s3', kind: 'LAN', ip: '10.0.2.15', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '192.168.1.50', family: 'inet'},
        {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '2001:db8::50', family: 'inet6'},
        {iface: 'enx00112233', kind: 'USB', ip: '192.168.42.10', family: 'inet'},
        {iface: 'tailscale0', kind: 'Tailscale', ip: '100.64.0.12', family: 'inet'},
        {iface: 'tailscale0', kind: 'Tailscale', ip: 'fd7a:115c:a1e0::12', family: 'inet6'},
    ], ['wlp2s0']);
    const cmds = buildConnectionCommands({
        user: 'bob',
        host: 'desk',
        addresses,
        mdnsActive: true,
        mdnsLabel: 'mDNS',
    });
    assert.deepEqual(cmds.map(c => c.cmd), [
        'ssh bob@192.168.1.50',
        'ssh bob@100.64.0.12',
        'ssh bob@desk.local',
        'ssh bob@2001:db8::50',
        'ssh bob@10.0.2.15',
        'ssh bob@192.168.42.10',
        'ssh bob@fd7a:115c:a1e0::12',
    ]);
    assert.deepEqual(cmds[0], {label: 'Wi-Fi · wlp2s0', cmd: 'ssh bob@192.168.1.50'});

    // With no default route (offline LAN), mDNS still comes before the plain interface list.
    const offline = buildConnectionCommands({
        user: 'bob',
        host: 'desk.local',
        addresses: prioritizeAddresses([
            {iface: 'enp0s3', kind: 'LAN', ip: '10.0.2.15', family: 'inet'},
            {iface: 'wlp2s0', kind: 'Wi-Fi', ip: '192.168.1.50', family: 'inet'},
        ], []),
        mdnsActive: true,
        mdnsLabel: 'mDNS',
    });
    assert.deepEqual(offline.map(c => c.cmd), ['ssh bob@desk.local', 'ssh bob@10.0.2.15', 'ssh bob@192.168.1.50']);
});

test('splitOverflow folds only when at least two rows would be hidden', () => {
    const rows = (n: number): number[] => Array.from({length: n}, (_, i) => i);
    assert.deepEqual(splitOverflow(rows(0), 3), {visible: [], hidden: []});
    assert.deepEqual(splitOverflow(rows(3), 3), {visible: [0, 1, 2], hidden: []});
    assert.deepEqual(splitOverflow(rows(4), 3), {visible: [0, 1, 2, 3], hidden: []});
    assert.deepEqual(splitOverflow(rows(5), 3), {visible: [0, 1, 2], hidden: [3, 4]});
    assert.equal(splitOverflow(rows(12), 4).hidden.length, 8);
    // A limit below one still shows one row before folding.
    assert.deepEqual(splitOverflow(rows(3), 0), {visible: [0], hidden: [1, 2]});

    const items = rows(5);
    splitOverflow(items, 2);
    assert.deepEqual(items, rows(5), 'input is not modified');
    assert.ok(MAX_VISIBLE_COMMANDS >= 2 && MAX_VISIBLE_PEERS >= 2);
});

test('summarizePeers sorts hosts numerically so rows stay put between refreshes', () => {
    const summary = summarizePeers(['192.168.1.10', '192.168.1.9', '10.0.0.2', '192.168.1.10', '2001:db8::1']);
    assert.equal(summary.total, 5);
    assert.equal(summary.uniquePeers, 4);
    assert.deepEqual(summary.displayList, ['10.0.0.2', '192.168.1.9', '192.168.1.10 (×2)', '2001:db8::1']);
    assert.deepEqual(summarizePeers([]), {total: 0, uniquePeers: 0, entries: [], displayList: []});
});
