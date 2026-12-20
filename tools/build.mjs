#!/usr/bin/env node
// Build the installable extension into dist/:
//   1. tsc compiles src/**/*.ts -> dist/**/*.js (1:1, ES modules for GJS)
//   2. static files from data/ are copied next to them
//   3. schemas are compiled
//   4. translations from po/ are compiled into dist/locale
//   5. sanity checks on the output (no .ts imports left, required files present)
import {execFileSync} from 'node:child_process';
import {cpSync, existsSync, readdirSync, readFileSync, rmSync, statSync} from 'node:fs';
import {dirname, join, relative} from 'node:path';
import {fileURLToPath} from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
const data = join(root, 'data');

rmSync(dist, {recursive: true, force: true});
execFileSync(join(root, 'node_modules', '.bin', 'tsc'), ['-p', join(root, 'tsconfig.json')], {stdio: 'inherit'});

for (const entry of ['metadata.json', 'stylesheet.css', 'icons', 'schemas'])
    cpSync(join(data, entry), join(dist, entry), {recursive: true});
execFileSync('glib-compile-schemas', ['--strict', join(dist, 'schemas')], {stdio: 'inherit'});

execFileSync(process.execPath, [join(root, 'scripts', 'compile-mo.mjs'), join(root, 'po'), join(dist, 'locale')], {stdio: 'inherit'});

function walk(dir) {
    return readdirSync(dir).flatMap(name => {
        const path = join(dir, name);
        return statSync(path).isDirectory() ? walk(path) : [path];
    });
}

const problems = [];
for (const file of walk(dist).filter(f => f.endsWith('.js'))) {
    const text = readFileSync(file, 'utf8');
    for (const match of text.matchAll(/(?:from|import)\s+'(\.[^']+)'/g)) {
        const target = join(dirname(file), match[1]);
        if (match[1].endsWith('.ts'))
            problems.push(`${relative(root, file)}: .ts import left: ${match[1]}`);
        else if (!match[1].endsWith('.js') || !existsSync(target))
            problems.push(`${relative(root, file)}: bad import ${match[1]}`);
    }
}
for (const required of ['extension.js', 'prefs.js', 'metadata.json', 'stylesheet.css', 'schemas/gschemas.compiled'])
    if (!existsSync(join(dist, required)))
        problems.push(`missing dist/${required}`);

if (problems.length) {
    console.error(problems.join('\n'));
    process.exit(1);
}
console.log(`built ${relative(process.cwd(), dist) || dist}`);
