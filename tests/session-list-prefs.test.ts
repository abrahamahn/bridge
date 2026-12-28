import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  addHiddenSessionId,
  loadHiddenSessions,
  loadSessionOrder,
  nudgeSessionId,
  partitionAndOrderSessions,
  removeHiddenSessionId,
  reorderSessionIds,
  saveHiddenSessions,
  saveSessionOrder,
} from '../web/session-list-prefs.js';

function createMemoryStorage() {
  const map = new Map<string, string>();
  return {
    getItem(key: string) {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string) {
      map.set(key, String(value));
    },
  };
}

describe('session-list-prefs', () => {
  it('orders sessions by saved order and appends newly discovered sessions in live order', () => {
    const items = [
      { id: 's1', title: 'Alpha' },
      { id: 's2', title: 'Beta' },
      { id: 's3', title: 'Gamma' },
      { id: 's4', title: 'Delta' },
    ];
    const { visible, hidden } = partitionAndOrderSessions(
      items,
      ['s3', 'offline-id', 's1'],
      ['s2'],
    );
    expect(visible.map((x) => x.id)).toEqual(['s3', 's1', 's4']);
    expect(hidden.map((x) => x.id)).toEqual(['s2']);
  });

  it('reorders dragged sessions before or after target while preserving hidden and offline IDs', () => {
    const live = ['a', 'b', 'c', 'd'];
    const saved = ['a', 'hidden-x', 'b', 'offline-y', 'c', 'd'];

    const movedBefore = reorderSessionIds(live, saved, 'd', 'a', 'before');
    expect(movedBefore).toEqual(['d', 'a', 'hidden-x', 'b', 'offline-y', 'c']);

    const movedAfter = reorderSessionIds(live, movedBefore, 'd', 'b', 'after');
    expect(movedAfter).toEqual(['a', 'hidden-x', 'b', 'd', 'offline-y', 'c']);

    const movedToEnd = reorderSessionIds(live, movedAfter, 'a', null, 'after');
    expect(movedToEnd).toEqual(['hidden-x', 'b', 'd', 'offline-y', 'c', 'a']);

    // Self-drop is a no-op
    expect(reorderSessionIds(live, movedToEnd, 'b', 'b', 'before')).toEqual(movedToEnd);
  });

  it('nudges visible items up and down across hidden gaps and clamps at ends', () => {
    const live = ['a', 'b', 'c', 'd'];
    const saved = ['a', 'b', 'c', 'd'];
    // Suppose 'b' is hidden, so visible is ['a', 'c', 'd']
    const up = nudgeSessionId(['a', 'c', 'd'], live, saved, 'c', -1);
    expect(partitionAndOrderSessions(live.map((id) => ({ id })), up, ['b']).visible.map((x) => x.id))
      .toEqual(['c', 'a', 'd']);

    const down = nudgeSessionId(['c', 'a', 'd'], live, up, 'c', 1);
    expect(partitionAndOrderSessions(live.map((id) => ({ id })), down, ['b']).visible.map((x) => x.id))
      .toEqual(['a', 'c', 'd']);

    // Clamping at first/last keeps order unchanged
    expect(nudgeSessionId(['a', 'c', 'd'], live, saved, 'a', -1)).toEqual(saved);
    expect(nudgeSessionId(['a', 'c', 'd'], live, saved, 'd', 1)).toEqual(saved);
  });

  it('isolates order and hidden preferences per app in storage', () => {
    const storage = createMemoryStorage();
    saveSessionOrder('antigravity', ['agy-2', 'agy-1'], storage);
    saveSessionOrder('aside', ['as-3', 'as-1'], storage);
    saveHiddenSessions('antigravity', addHiddenSessionId([], 'agy-9'), storage);
    saveHiddenSessions('aside', addHiddenSessionId([], 'as-2'), storage);

    expect(loadSessionOrder('antigravity', storage)).toEqual(['agy-2', 'agy-1']);
    expect(loadSessionOrder('aside', storage)).toEqual(['as-3', 'as-1']);
    expect(loadHiddenSessions('antigravity', storage)).toEqual(['agy-9']);
    expect(loadHiddenSessions('aside', storage)).toEqual(['as-2']);

    saveHiddenSessions(
      'antigravity',
      removeHiddenSessionId(loadHiddenSessions('antigravity', storage), 'agy-9'),
      storage,
    );
    expect(loadHiddenSessions('antigravity', storage)).toEqual([]);
    expect(loadHiddenSessions('aside', storage)).toEqual(['as-2']);
  });

  it('wires drag reorder and hide/unhide while omitting raw conversation/session IDs on the frontend', () => {
    const indexHtml = fs.readFileSync(path.resolve(process.cwd(), 'web/index.html'), 'utf8');
    const appJs = fs.readFileSync(path.resolve(process.cwd(), 'web/app.js'), 'utf8');
    const stylesCss = fs.readFileSync(path.resolve(process.cwd(), 'web/styles.css'), 'utf8');

    // No visible Conversation ID / Session ID inputs or 8-char ID pills
    expect(indexHtml).not.toContain('Conversation ID');
    expect(indexHtml).not.toContain('Session ID');
    expect(indexHtml).not.toContain('bind-left-manual');
    expect(indexHtml).not.toContain('bind-right-manual');
    expect(appJs).not.toContain('class="pick-id"');
    expect(stylesCss).not.toContain('.pick-id');

    // Drag reorder (pointer events + keyboard) + hide/unhide UI hooks present in web/ and Core daemon/ui/
    expect(indexHtml).toContain('id="left-hidden-toggle"');
    expect(indexHtml).toContain('id="right-hidden-toggle"');
    expect(appJs).toContain('pointerdown');
    expect(appJs).toContain('commitReorder');
    expect(appJs).toContain('data-hide-pick=');
    expect(appJs).toContain('data-unhide-pick=');
    expect(appJs).toContain('data-unhide-all=');

    const coreHtml = fs.readFileSync(path.resolve(process.cwd(), 'daemon/ui/index.html'), 'utf8');
    const relayPanelJs = fs.readFileSync(path.resolve(process.cwd(), 'daemon/ui/relay-panel.js'), 'utf8');
    expect(coreHtml).not.toContain('Conversation ID');
    expect(coreHtml).not.toContain('Session ID');
    expect(coreHtml).toContain('id="r-left-hidden-toggle"');
    expect(coreHtml).toContain('id="r-right-hidden-toggle"');
    expect(relayPanelJs).toContain('pointerdown');
    expect(relayPanelJs).toContain('reorderSessionIds');
    expect(relayPanelJs).toContain('data-r-hide-pick=');
    expect(relayPanelJs).toContain('data-r-unhide-pick=');
  });
});
