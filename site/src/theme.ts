/** The choice is kept under the same name as in the product. public/theme-init.js applies it before the page is drawn. */
const KEY = 'theme';
const root = document.documentElement;
const system = matchMedia('(prefers-color-scheme: dark)');
const isDark = () => (root.dataset.theme ? root.dataset.theme === 'dark' : system.matches);

const button = document.querySelector<HTMLButtonElement>('[data-theme-toggle]')!;
const label = button.querySelector('.visually-hidden')!;
const describe = () => (label.textContent = `Switch to ${isDark() ? 'light' : 'dark'} theme`);

button.addEventListener('click', () => {
  const next = isDark() ? 'light' : 'dark';
  root.dataset.theme = next;
  try {
    localStorage.setItem(KEY, next);
  } catch {
    // Still switches this page when storage is blocked.
  }
  describe();
});
system.addEventListener('change', describe);
describe();
button.hidden = false;
