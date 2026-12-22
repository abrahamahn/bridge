#!/usr/bin/env node
/**
 * Bridge Chromium Fork Validator & Quilt Patch Runner.
 *
 * Modes:
 *   node chromium/build/apply-patches.mjs --validate
 *     Runs CI-safe integrity checks without needing a 100GB Chromium checkout:
 *       1. VERSION.json schema and license check
 *       2. app/BRANDING required keys and separate User Data dir check
 *       3. patches/series integrity, Bridge-Intent header, and zero-GPL hygiene
 *       4. BUILD.gn component extension resource list matches ../extension/
 *       5. Zero personal workstation paths under chromium/
 *
 *   node chromium/build/apply-patches.mjs --chromium-src <path> [--check | --revert]
 *     Applies, dry-run checks, or reverts chromium/patches/series against a
 *     Chromium src checkout via `git apply`.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_CHROMIUM_DIR = path.resolve(__dirname, '..');
const DEFAULT_REPO_ROOT = path.resolve(DEFAULT_CHROMIUM_DIR, '..');

const GPL_FORBIDDEN_RE =
  /\b(GNU\s+General\s+Public\s+License|GNU\s+Affero|GPL-2\.0|GPL-3\.0|GPLv[23]|AGPL|LGPL-2|LGPL-3)\b/i;
const PERSONAL_PATH_RE =
  /(?:\/home\/(?!user\b|\$)[a-z0-9._-]+\/|C:\\Users\\(?!Public\b|<|%|\$)[a-z0-9._-]+\\)/i;

export function parseSeriesFile(seriesPath) {
  if (!fs.existsSync(seriesPath)) {
    return [];
  }
  const patchesDir = path.dirname(seriesPath);
  const rawLines = fs.readFileSync(seriesPath, 'utf8').split(/\r?\n/);
  const entries = [];
  for (const raw of rawLines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const fullPath = path.resolve(patchesDir, line);
    if (!fullPath.startsWith(patchesDir + path.sep)) {
      throw new Error(`Patch entry escapes patches directory: ${line}`);
    }
    if (!fs.existsSync(fullPath)) {
      throw new Error(`Patch listed in series does not exist: ${line}`);
    }
    entries.push({ name: line, path: fullPath });
  }
  return entries;
}

export function parseBrandingFile(brandingPath) {
  const map = new Map();
  const lines = fs.readFileSync(brandingPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) {
      throw new Error(`Invalid BRANDING line: ${line}`);
    }
    map.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
  }
  return map;
}

export function walkFiles(dir, base = dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, base));
    } else if (entry.isFile()) {
      out.push(path.relative(base, full).replace(/\\/g, '/'));
    }
  }
  return out.sort();
}

export function extractGnCopySources(buildGnText, targetName) {
  const pattern = new RegExp(
    `copy\\(\\s*"${targetName}"\\s*\\)\\s*\\{[\\s\\S]*?sources\\s*=\\s*\\[([\\s\\S]*?)\\]`,
    'm',
  );
  const match = buildGnText.match(pattern);
  if (!match) {
    throw new Error(`GN copy target "${targetName}" not found in BUILD.gn`);
  }
  const sources = [];
  for (const m of match[1].matchAll(/"([^"]+)"/g)) {
    sources.push(m[1]);
  }
  return sources.sort();
}

export function validatePatchFile(patchPath) {
  const text = fs.readFileSync(patchPath, 'utf8');
  const errors = [];
  const name = path.basename(patchPath);
  if (!/^Bridge-Intent:\s+\S+/m.test(text)) {
    errors.push(`${name}: missing required "Bridge-Intent: <one-line summary>" header`);
  }
  if (GPL_FORBIDDEN_RE.test(text)) {
    errors.push(`${name}: forbidden GPL/AGPL/LGPL license text detected (BSD-3/MIT only)`);
  }
  if (PERSONAL_PATH_RE.test(text)) {
    errors.push(`${name}: personal workstation path detected`);
  }
  return errors;
}

export function validateForkTree({
  chromiumDir = DEFAULT_CHROMIUM_DIR,
  repoRoot = DEFAULT_REPO_ROOT,
} = {}) {
  const errors = [];

  // 1. VERSION.json
  const versionPath = path.join(chromiumDir, 'VERSION.json');
  if (!fs.existsSync(versionPath)) {
    errors.push('Missing chromium/VERSION.json');
  } else {
    try {
      const meta = JSON.parse(fs.readFileSync(versionPath, 'utf8'));
      if (meta.product !== 'Bridge') errors.push('VERSION.json: product must be "Bridge"');
      if (!Number.isInteger(meta?.chromium?.milestone) || meta.chromium.milestone < 140) {
        errors.push('VERSION.json: chromium.milestone must be a valid integer >= 140');
      }
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(String(meta?.chromium?.version ?? ''))) {
        errors.push('VERSION.json: chromium.version must be a 4-part Chromium version');
      }
      if (meta?.chromium?.license !== 'BSD-3-Clause') {
        errors.push('VERSION.json: chromium.license must be "BSD-3-Clause"');
      }
    } catch (err) {
      errors.push(`VERSION.json: invalid JSON (${err.message})`);
    }
  }

  // 2. app/BRANDING
  const brandingPath = path.join(chromiumDir, 'app', 'BRANDING');
  if (!fs.existsSync(brandingPath)) {
    errors.push('Missing chromium/app/BRANDING');
  } else {
    try {
      const branding = parseBrandingFile(brandingPath);
      const requiredKeys = [
        'COMPANY_FULLNAME',
        'COMPANY_SHORTNAME',
        'PRODUCT_FULLNAME',
        'PRODUCT_SHORTNAME',
        'MAC_BUNDLE_ID',
        'USER_DATA_DIR_NAME',
      ];
      for (const k of requiredKeys) {
        if (!branding.get(k)) errors.push(`app/BRANDING: missing value for ${k}`);
      }
      const userData = branding.get('USER_DATA_DIR_NAME') || '';
      if (/^(chrome|chromium|google)$/i.test(userData)) {
        errors.push(`app/BRANDING: USER_DATA_DIR_NAME "${userData}" collides with stock Chrome/Chromium`);
      }
    } catch (err) {
      errors.push(`app/BRANDING: ${err.message}`);
    }
  }

  // 3. patches/series + patch hygiene
  const seriesPath = path.join(chromiumDir, 'patches', 'series');
  let patches = [];
  try {
    patches = parseSeriesFile(seriesPath);
    for (const p of patches) {
      errors.push(...validatePatchFile(p.path));
    }
  } catch (err) {
    errors.push(`patches/series: ${err.message}`);
  }

  // 4. BUILD.gn extension file sync
  const buildGnPath = path.join(chromiumDir, 'BUILD.gn');
  const extensionDir = path.join(repoRoot, 'extension');
  if (!fs.existsSync(buildGnPath)) {
    errors.push('Missing chromium/BUILD.gn');
  } else if (fs.existsSync(extensionDir)) {
    try {
      const buildGnText = fs.readFileSync(buildGnPath, 'utf8');
      const gnSources = extractGnCopySources(buildGnText, 'bridge_component_extension_resources');
      const actualExtensionFiles = walkFiles(extensionDir).map((rel) => `extension/${rel}`);
      const missingInGn = actualExtensionFiles.filter((f) => !gnSources.includes(f));
      const extraInGn = gnSources.filter((f) => !actualExtensionFiles.includes(f));
      if (missingInGn.length > 0) {
        errors.push(`BUILD.gn missing extension files: ${missingInGn.join(', ')}`);
      }
      if (extraInGn.length > 0) {
        errors.push(`BUILD.gn references nonexistent extension files: ${extraInGn.join(', ')}`);
      }
    } catch (err) {
      errors.push(`BUILD.gn: ${err.message}`);
    }
  }

  // 5. License & personal path scan across chromium/
  for (const rel of walkFiles(chromiumDir)) {
    if (rel === 'build/apply-patches.mjs') continue; // contains regex patterns
    const full = path.join(chromiumDir, rel);
    const ext = path.extname(rel).toLowerCase();
    if (['.png', '.ico', '.icns', '.zip'].includes(ext)) continue;
    const text = fs.readFileSync(full, 'utf8');
    if (PERSONAL_PATH_RE.test(text)) {
      errors.push(`chromium/${rel}: personal workstation path detected`);
    }
    if (rel.startsWith('browser/') || rel.startsWith('chromium_src/') || rel.startsWith('components/')) {
      if (GPL_FORBIDDEN_RE.test(text)) {
        errors.push(`chromium/${rel}: forbidden GPL/AGPL/LGPL license text detected`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    patchCount: patches.length,
    errors,
  };
}

export function applyPatchSeries({
  chromiumSrc,
  chromiumDir = DEFAULT_CHROMIUM_DIR,
  check = false,
  revert = false,
}) {
  const resolvedSrc = path.resolve(chromiumSrc);
  if (!fs.existsSync(resolvedSrc)) {
    throw new Error(`Chromium src directory does not exist: ${resolvedSrc}`);
  }
  const seriesPath = path.join(chromiumDir, 'patches', 'series');
  const patches = parseSeriesFile(seriesPath);
  for (const p of patches) {
    const patchErrors = validatePatchFile(p.path);
    if (patchErrors.length > 0) {
      throw new Error(`Patch hygiene failed:\n  - ${patchErrors.join('\n  - ')}`);
    }
  }

  const ordered = revert ? [...patches].reverse() : patches;
  for (const patch of ordered) {
    const args = ['-C', resolvedSrc, 'apply'];
    if (revert) args.push('-R');
    if (check) args.push('--check');
    args.push(patch.path);
    const res = spawnSync('git', args, { encoding: 'utf8' });
    if (res.status !== 0) {
      throw new Error(`git apply failed for ${patch.name}: ${(res.stderr || res.stdout || '').trim()}`);
    }
  }
  return { applied: ordered.map((p) => p.name) };
}

function parseCliArgs(argv) {
  const out = { validate: false, check: false, revert: false, chromiumSrc: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--validate') out.validate = true;
    else if (a === '--check') out.check = true;
    else if (a === '--revert') out.revert = true;
    else if (a === '--chromium-src') out.chromiumSrc = argv[++i] || '';
    else if (a === '--help' || a === '-h') out.help = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  try {
    const args = parseCliArgs(process.argv.slice(2));
    if (args.help || (!args.validate && !args.chromiumSrc)) {
      console.log(
        'Usage:\n' +
          '  node chromium/build/apply-patches.mjs --validate\n' +
          '  node chromium/build/apply-patches.mjs --chromium-src <path> [--check | --revert]',
      );
      process.exit(args.help ? 0 : 1);
    }

    if (args.validate) {
      const result = validateForkTree();
      if (!result.ok) {
        console.error('Bridge Chromium fork validation FAILED:');
        for (const err of result.errors) console.error(`  - ${err}`);
        process.exit(1);
      }
      console.log(
        `Bridge Chromium fork validation PASSED (${result.patchCount} patch(es) in series, extension/BUILD.gn synced, BSD-3/MIT clean).`,
      );
    }

    if (args.chromiumSrc) {
      const action = args.check ? 'Checked' : args.revert ? 'Reverted' : 'Applied';
      const { applied } = applyPatchSeries({
        chromiumSrc: args.chromiumSrc,
        check: args.check,
        revert: args.revert,
      });
      if (applied.length === 0) {
        console.log('chromium/patches/series is empty — nothing to apply (expected for M0).');
      } else {
        console.log(`${action} ${applied.length} patch(es): ${applied.join(', ')}`);
      }
    }
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}
