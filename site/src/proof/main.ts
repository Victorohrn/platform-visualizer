import { answer, START, TONE_WORDS, type Question } from './answers.ts';
import { renderGroups, renderHeadline } from './render.ts';

const root = document.querySelector<HTMLElement>('[data-proof]')!;
const headline = root.querySelector('[data-headline]')!;
const groups = root.querySelector('[data-groups]')!;
const nodes = [...root.querySelectorAll<HTMLElement>('[data-node]')];
const links = [...root.querySelectorAll<SVGPathElement>('[data-link]')];
const calm = matchMedia('(prefers-reduced-motion: reduce)');
const STEP_MS = 70;

const chosen = (name: string) => root.querySelector<HTMLInputElement>(`input[name="${name}"]:checked`)!.value;

function show() {
  const result = answer(chosen('entity'), chosen('question') as Question);
  headline.innerHTML = renderHeadline(result);
  groups.innerHTML = renderGroups(result);
  for (const node of nodes) {
    const id = node.dataset.node!;
    const tone = result.tones.get(id) ?? 'plain';
    node.dataset.tone = tone;
    node.querySelector('.node-state')!.textContent = TONE_WORDS[tone];
    node.style.transitionDelay = calm.matches ? '' : `${(result.steps.get(id) ?? 0) * STEP_MS}ms`;
  }
  for (const link of links) {
    const tone = result.links.get(link.dataset.link!);
    link.dataset.tone = tone ?? 'plain';
    // Later siblings are drawn on top.
    if (tone) link.parentElement!.append(link);
  }
}

root.addEventListener('change', show);
for (const controls of root.querySelectorAll<HTMLFieldSetElement>('[data-controls]')) controls.disabled = false;
// A browser may bring back an earlier choice when somebody returns to the page.
if (chosen('entity') !== START.id || chosen('question') !== START.question) show();
