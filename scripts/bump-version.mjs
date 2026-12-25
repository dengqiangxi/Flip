#!/usr/bin/env node
/**
 * Unified version bump & consistency gate for Flip (Plan 5).
 *
 * Usage:
 *   node scripts/bump-version.mjs --check              # Verify all manifests match
 *   node scripts/bump-version.mjs --check-tag v0.6.3   # Also verify git tag matches
 *   node scripts/bump-version.mjs 0.6.3                # Atomically update all version files
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function readWorkspaceCargoVersion(filePath) {
  const text = fs.readFileSync(filePath, 'utf8');
  const sec = text.match(/\[workspace\.package\][\s\S]*?(?=\n\[|$)/);
  if (!sec) throw new Error(`Missing [workspace.package] in ${filePath}`);
  const m = sec[0].match(/^version\s*=\s*"([^"]+)"/m);
  if (!m) throw new Error(`Missing version under [workspace.package] in ${filePath}`);
  return m[1];
}

function writeWorkspaceCargoVersion(filePath, nextVersion) {
  const text = fs.readFileSync(filePath, 'utf8');
  const updated = text.replace(
    /(\[workspace\.package\][\s\S]*?^version\s*=\s*")([^"]+)(")/m,
    `$1${nextVersion}$3`,
  );
  if (updated === text && readWorkspaceCargoVersion(filePath) !== nextVersion) {
    throw new Error(`Failed to update version in ${filePath}`);
  }
  fs.writeFileSync(filePath, updated, 'utf8');
}

function readJsonVersion(filePath, lockfileRoot = false) {
  const obj = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (lockfileRoot) {
    return obj.packages?.['']?.version ?? null;
  }
  return obj.version ?? null;
}

function writeJsonVersion(filePath, nextVersion, isLockfile = false) {
  const text = fs.readFileSync(filePath, 'utf8');
  const obj = JSON.parse(text);
  obj.version = nextVersion;
  if (isLockfile && obj.packages && obj.packages['']) {
    obj.packages[''].version = nextVersion;
  }
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', 'utf8');
}

function collectCurrentVersions() {
  const files = {
    'Cargo.toml [workspace.package]': readWorkspaceCargoVersion(path.join(ROOT, 'Cargo.toml')),
    'src-tauri/tauri.conf.json': readJsonVersion(path.join(ROOT, 'src-tauri/tauri.conf.json')),
    'package.json': readJsonVersion(path.join(ROOT, 'package.json')),
    'package-lock.json (top-level)': readJsonVersion(path.join(ROOT, 'package-lock.json')),
    'package-lock.json (packages[""])': readJsonVersion(path.join(ROOT, 'package-lock.json'), true),
  };

  // Also ensure member crates inherit workspace version rather than drifting
  for (const member of [
    'crates/flip-primitives/Cargo.toml',
    'crates/flip-core/Cargo.toml',
    'src-tauri/Cargo.toml',
  ]) {
    const content = fs.readFileSync(path.join(ROOT, member), 'utf8');
    if (!/^version\.workspace\s*=\s*true/m.test(content)) {
      const m = content.match(/^version\s*=\s*"([^"]+)"/m);
      files[member] = m ? m[1] : 'MISSING';
    }
  }
  return files;
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  console.log('Usage:\n  node scripts/bump-version.mjs --check [--check-tag vX.Y.Z]\n  node scripts/bump-version.mjs <semver>');
  process.exit(0);
}

if (args.includes('--check') || args.includes('--check-tag')) {
  const tagIdx = args.indexOf('--check-tag');
  const expectedTag = tagIdx >= 0 ? args[tagIdx + 1] : null;
  const versions = collectCurrentVersions();
  const unique = new Set(Object.values(versions));

  if (unique.size !== 1) {
    console.error('[bump-version] Version mismatch across manifests:');
    for (const [k, v] of Object.entries(versions)) {
      console.error(`  - ${k}: ${v}`);
    }
    process.exit(1);
  }

  const [current] = [...unique];
  if (!SEMVER_RE.test(current)) {
    console.error(`[bump-version] Invalid semver '${current}'`);
    process.exit(1);
  }

  if (expectedTag) {
    const cleanTag = expectedTag.replace(/^refs\/tags\//, '').replace(/^v/, '');
    if (cleanTag !== current) {
      console.error(
        `[bump-version] Release tag '${expectedTag}' (${cleanTag}) does not match workspace version '${current}'`,
      );
      process.exit(1);
    }
  }

  console.log(`[bump-version] OK — all manifests synchronized at v${current}.`);
  process.exit(0);
}

const nextVersion = args[0].replace(/^v/, '');
if (!SEMVER_RE.test(nextVersion)) {
  console.error(`[bump-version] Invalid target semver: '${args[0]}'`);
  process.exit(1);
}

writeWorkspaceCargoVersion(path.join(ROOT, 'Cargo.toml'), nextVersion);
writeJsonVersion(path.join(ROOT, 'src-tauri/tauri.conf.json'), nextVersion, false);
writeJsonVersion(path.join(ROOT, 'package.json'), nextVersion, false);
writeJsonVersion(path.join(ROOT, 'package-lock.json'), nextVersion, true);

console.log(`[bump-version] Updated all manifests to v${nextVersion}.`);
console.log('Remember to refresh Cargo.lock via `cargo check --workspace` before committing.');
