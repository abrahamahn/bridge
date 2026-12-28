import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  applyPatchSeries,
  extractGnCopySources,
  parseBrandingFile,
  parseSeriesFile,
  validateForkTree,
  validatePatchFile,
} from '../chromium/build/apply-patches.mjs';

const REPO_ROOT = path.resolve(__dirname, '..');
const CHROMIUM_DIR = path.join(REPO_ROOT, 'chromium');

const tmpDirs: string[] = [];
function makeTmpDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Bridge Thin Chromium Fork (ADR-0002)', () => {
  it('validates the live chromium/ fork tree cleanly (VERSION, BRANDING, M1 patches, BUILD.gn extension sync, BSD-3/MIT hygiene)', () => {
    const res = validateForkTree({ chromiumDir: CHROMIUM_DIR, repoRoot: REPO_ROOT });
    expect(res.errors).toEqual([]);
    expect(res.ok).toBe(true);
    expect(res.patchCount).toBe(3);
  });

  it('defines non-colliding Bridge BRANDING metadata', () => {
    const branding = parseBrandingFile(path.join(CHROMIUM_DIR, 'app', 'BRANDING'));
    expect(branding.get('PRODUCT_SHORTNAME')).toBe('Bridge');
    expect(branding.get('PRODUCT_FULLNAME')).toBe('Bridge');
    expect(branding.get('USER_DATA_DIR_NAME')).toBe('Bridge');
    expect(branding.get('MAC_BUNDLE_ID')).toBe('dev.bridgebrowser.Bridge');
  });

  it('includes extension/snapshot-dom.js and headless component runtime files in chromium/BUILD.gn without duplicate UI pages', () => {
    const gn = fs.readFileSync(path.join(CHROMIUM_DIR, 'BUILD.gn'), 'utf8');
    const sources = extractGnCopySources(gn, 'bridge_component_extension_resources');
    expect(sources).toContain('extension/manifest.json');
    expect(sources).toContain('extension/background.js');
    expect(sources).toContain('extension/snapshot-dom.js');
    expect(sources).not.toContain('extension/sidepanel.html');
    expect(sources).not.toContain('extension/options.html');
  });

  it('rejects patches missing Bridge-Intent header or containing GPL license text', () => {
    const tmp = makeTmpDir('bridge-patch-hygiene-');
    const badIntent = path.join(tmp, '0001-no-intent.patch');
    fs.writeFileSync(badIntent, '--- a/foo\n+++ b/foo\n@@ -1 +1 @@\n-a\n+b\n', 'utf8');
    expect(validatePatchFile(badIntent).some((e: string) => e.includes('Bridge-Intent'))).toBe(true);

    const gplPatch = path.join(tmp, '0002-gpl.patch');
    fs.writeFileSync(
      gplPatch,
      'Bridge-Intent: test\n// Licensed under GPL-3.0\n--- a/foo\n+++ b/foo\n',
      'utf8',
    );
    expect(validatePatchFile(gplPatch).some((e: string) => e.includes('GPL'))).toBe(true);
  });

  it('rejects missing or path-escaping entries in patches/series', () => {
    const tmp = makeTmpDir('bridge-series-');
    const series = path.join(tmp, 'series');
    fs.writeFileSync(series, '../escape.patch\n', 'utf8');
    expect(() => parseSeriesFile(series)).toThrow(/escapes/);

    fs.writeFileSync(series, '9999-missing.patch\n', 'utf8');
    expect(() => parseSeriesFile(series)).toThrow(/does not exist/);
  });

  it('applies, checks, and reverts a valid quilt patch series against a git checkout', () => {
    const tmp = makeTmpDir('bridge-quilt-');
    const fakeSrc = path.join(tmp, 'src');
    const fakeChromiumDir = path.join(tmp, 'chromium');
    const patchesDir = path.join(fakeChromiumDir, 'patches');
    fs.mkdirSync(fakeSrc, { recursive: true });
    fs.mkdirSync(patchesDir, { recursive: true });

    execFileSync('git', ['init', '-q'], { cwd: fakeSrc });
    fs.writeFileSync(path.join(fakeSrc, 'hello.txt'), 'line1\nline2\n', 'utf8');
    execFileSync('git', ['add', 'hello.txt'], { cwd: fakeSrc });
    execFileSync(
      'git',
      ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-q', '-m', 'init'],
      { cwd: fakeSrc },
    );

    const patchBody = [
      'Bridge-Intent: Replace line2 with bridge marker for quilt test',
      'diff --git a/hello.txt b/hello.txt',
      '--- a/hello.txt',
      '+++ b/hello.txt',
      '@@ -1,2 +1,2 @@',
      ' line1',
      '-line2',
      '+line2-bridge',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(patchesDir, '0001-hello.patch'), patchBody, 'utf8');
    fs.writeFileSync(path.join(patchesDir, 'series'), '0001-hello.patch\n', 'utf8');

    const checkRes = applyPatchSeries({
      chromiumSrc: fakeSrc,
      chromiumDir: fakeChromiumDir,
      check: true,
    });
    expect(checkRes.applied).toEqual(['0001-hello.patch']);
    expect(fs.readFileSync(path.join(fakeSrc, 'hello.txt'), 'utf8')).toBe('line1\nline2\n');

    applyPatchSeries({ chromiumSrc: fakeSrc, chromiumDir: fakeChromiumDir });
    expect(fs.readFileSync(path.join(fakeSrc, 'hello.txt'), 'utf8')).toBe('line1\nline2-bridge\n');

    applyPatchSeries({ chromiumSrc: fakeSrc, chromiumDir: fakeChromiumDir, revert: true });
    expect(fs.readFileSync(path.join(fakeSrc, 'hello.txt'), 'utf8')).toBe('line1\nline2\n');
  });

  it('detects extension/BUILD.gn drift when an extension file is missing from BUILD.gn', () => {
    const tmp = makeTmpDir('bridge-drift-');
    const fakeChromium = path.join(tmp, 'chromium');
    const fakeExt = path.join(tmp, 'extension');
    fs.mkdirSync(path.join(fakeChromium, 'app'), { recursive: true });
    fs.mkdirSync(path.join(fakeChromium, 'patches'), { recursive: true });
    fs.mkdirSync(fakeExt, { recursive: true });

    fs.copyFileSync(path.join(CHROMIUM_DIR, 'VERSION.json'), path.join(fakeChromium, 'VERSION.json'));
    fs.copyFileSync(path.join(CHROMIUM_DIR, 'app', 'BRANDING'), path.join(fakeChromium, 'app', 'BRANDING'));
    fs.writeFileSync(path.join(fakeChromium, 'patches', 'series'), '# empty\n', 'utf8');
    fs.writeFileSync(
      path.join(fakeChromium, 'BUILD.gn'),
      'copy("bridge_component_extension_resources") {\n  sources = [\n    "extension/manifest.json",\n  ]\n}\n',
      'utf8',
    );
    fs.writeFileSync(path.join(fakeExt, 'manifest.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(fakeExt, 'new-file.js'), '// drifted\n', 'utf8');

    const res = validateForkTree({ chromiumDir: fakeChromium, repoRoot: tmp });
    expect(res.ok).toBe(false);
    expect(res.errors.some((e: string) => e.includes('extension/new-file.js'))).toBe(true);
  });
});
