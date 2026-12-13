#!/usr/bin/env node
/**
 * Compiles po/*.po files into GNU .mo binary catalogs under <outdir>/<lang>/LC_MESSAGES/.
 * Uses `msgfmt` when installed, or falls back to a pure Node.js GNU .mo writer.
 */
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const DOMAIN = 'ssh-quick-toggle';

function unquotePoString(literal) {
    const raw = literal.trim();
    if (!raw.startsWith('"') || !raw.endsWith('"'))
        throw new Error(`Invalid PO string literal: ${literal}`);
    return JSON.parse(raw);
}

function parsePo(content) {
    const entries = [];
    let current = null;
    let activeField = null;

    const flush = () => {
        if (!current)
            return;
        if (current.msgid !== undefined && !current.obsolete) {
            const orig = current.msgid_plural !== undefined
                ? `${current.msgid}\0${current.msgid_plural}`
                : current.msgid;
            const pluralIndices = Object.keys(current.msgstr)
                .map(Number)
                .sort((a, b) => a - b);
            const trans = pluralIndices.map(i => current.msgstr[i]).join('\0');
            if (orig === '' || trans.replace(/\0/g, '').length > 0) {
                entries.push({orig, trans});
            }
        }
        current = null;
        activeField = null;
    };

    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) {
            flush();
            continue;
        }
        if (line.startsWith('#~')) {
            if (!current)
                current = {msgstr: {}, obsolete: true};
            else
                current.obsolete = true;
            continue;
        }
        if (line.startsWith('#')) {
            if (!current && /fuzzy/.test(line))
                current = {msgstr: {}, obsolete: true};
            else if (current && /fuzzy/.test(line) && current.msgid === undefined)
                current.obsolete = true;
            continue;
        }

        if (!current)
            current = {msgstr: {}, obsolete: false};

        if (line.startsWith('msgid_plural ')) {
            activeField = 'msgid_plural';
            current.msgid_plural = unquotePoString(line.slice('msgid_plural '.length));
        } else if (line.startsWith('msgid ')) {
            activeField = 'msgid';
            current.msgid = unquotePoString(line.slice('msgid '.length));
        } else if (line.startsWith('msgstr[')) {
            const match = line.match(/^msgstr\[(\d+)\]\s+(".+")$/);
            if (!match)
                throw new Error(`Unsupported msgstr line: ${line}`);
            const idx = Number.parseInt(match[1], 10);
            activeField = `msgstr:${idx}`;
            current.msgstr[idx] = unquotePoString(match[2]);
        } else if (line.startsWith('msgstr ')) {
            activeField = 'msgstr:0';
            current.msgstr[0] = unquotePoString(line.slice('msgstr '.length));
        } else if (line.startsWith('"')) {
            const text = unquotePoString(line);
            if (activeField === 'msgid')
                current.msgid += text;
            else if (activeField === 'msgid_plural')
                current.msgid_plural += text;
            else if (activeField?.startsWith('msgstr:')) {
                const idx = Number.parseInt(activeField.split(':')[1], 10);
                current.msgstr[idx] = (current.msgstr[idx] ?? '') + text;
            }
        }
    }
    flush();
    return entries;
}

function buildMoBuffer(entries) {
    const records = entries.map(e => ({
        orig: Buffer.from(e.orig, 'utf8'),
        trans: Buffer.from(e.trans, 'utf8'),
    }));
    records.sort((a, b) => Buffer.compare(a.orig, b.orig));

    const n = records.length;
    const origTableOffset = 28;
    const transTableOffset = origTableOffset + n * 8;
    let dataOffset = transTableOffset + n * 8;

    const header = Buffer.alloc(dataOffset);
    header.writeUInt32LE(0x950412de, 0); // magic
    header.writeUInt32LE(0, 4);          // revision
    header.writeUInt32LE(n, 8);          // number of strings
    header.writeUInt32LE(origTableOffset, 12);
    header.writeUInt32LE(transTableOffset, 16);
    header.writeUInt32LE(0, 20);         // hash table size
    header.writeUInt32LE(0, 24);         // hash table offset

    const chunks = [header];
    const nul = Buffer.from([0]);

    for (let i = 0; i < n; i++) {
        const len = records[i].orig.length;
        header.writeUInt32LE(len, origTableOffset + i * 8);
        header.writeUInt32LE(dataOffset, origTableOffset + i * 8 + 4);
        chunks.push(records[i].orig, nul);
        dataOffset += len + 1;
    }

    for (let i = 0; i < n; i++) {
        const len = records[i].trans.length;
        header.writeUInt32LE(len, transTableOffset + i * 8);
        header.writeUInt32LE(dataOffset, transTableOffset + i * 8 + 4);
        chunks.push(records[i].trans, nul);
        dataOffset += len + 1;
    }

    return Buffer.concat(chunks);
}

function hasMsgfmt() {
    const r = spawnSync('msgfmt', ['--version'], {stdio: 'ignore'});
    return r.status === 0;
}

function main() {
    const [poDir = 'po', outDir = 'locale'] = process.argv.slice(2);
    if (!fs.existsSync(poDir))
        return;

    const poFiles = fs.readdirSync(poDir)
        .filter(f => f.endsWith('.po'))
        .sort();
    const useMsgfmt = hasMsgfmt();

    for (const file of poFiles) {
        const lang = path.basename(file, '.po');
        const poPath = path.join(poDir, file);
        const moDir = path.join(outDir, lang, 'LC_MESSAGES');
        const moPath = path.join(moDir, `${DOMAIN}.mo`);
        fs.mkdirSync(moDir, {recursive: true});

        if (useMsgfmt) {
            const res = spawnSync('msgfmt', ['-o', moPath, poPath], {stdio: 'inherit'});
            if (res.status !== 0)
                process.exit(res.status ?? 1);
        } else {
            const entries = parsePo(fs.readFileSync(poPath, 'utf8'));
            fs.writeFileSync(moPath, buildMoBuffer(entries));
        }
    }
}

main();
