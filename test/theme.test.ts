import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { applyThemePreference, readThemePreference, THEME_STORAGE_KEY } from '../src/web/theme.ts';

function mockBrowser(t: TestContext) {
  const dataset: Record<string, string> = {};
  const values = new Map<string, string>();
  const storage = {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  };
  for (const [key, value] of Object.entries({ document: { documentElement: { dataset } }, localStorage: storage })) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    t.after(() => {
      if (original) Object.defineProperty(globalThis, key, original);
      else Reflect.deleteProperty(globalThis, key);
    });
  }
  return { dataset, values };
}

test('missing and invalid preferences follow the system', (t) => {
  const { values } = mockBrowser(t);
  assert.equal(readThemePreference(), 'system');
  values.set(THEME_STORAGE_KEY, 'midnight');
  assert.equal(readThemePreference(), 'system');
});

test('applying a theme updates the document and persists only explicit preferences', (t) => {
  const { dataset, values } = mockBrowser(t);
  for (const pref of ['dark', 'light'] as const) {
    applyThemePreference(pref);
    assert.equal(dataset.theme, pref);
    assert.equal(values.get('theme'), pref);
    assert.equal(readThemePreference(), pref);
  }
  applyThemePreference('system');
  assert.equal('theme' in dataset, false);
  assert.equal(values.has('theme'), false);
  assert.equal(readThemePreference(), 'system');
});

test('blocked storage still allows theme changes for the current page', (t) => {
  const { dataset } = mockBrowser(t);
  Object.defineProperty(globalThis, 'localStorage', { get() { throw new Error('Storage blocked'); } });
  assert.equal(readThemePreference(), 'system');
  applyThemePreference('dark');
  assert.equal(dataset.theme, 'dark');
  applyThemePreference('system');
  assert.equal('theme' in dataset, false);
});
