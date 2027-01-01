import { KINDS, LAYER_NAMES, LAYERS, type Kind } from '../../../src/shared/model.ts';
import { GUTTER, NODE_HEIGHT, NODE_WIDTH, routeLink } from '../../../src/web/layout.ts';
import { answer, company, QUESTIONS, START, TONE_WORDS, type Answer } from './answers.ts';
import type { PlacedEntity } from './company.ts';
import { escape } from './html.ts';

/** Sizes in pixels. proof.css draws the same ones, and check.mjs compares the two. */
const CARD = NODE_WIDTH + 6;
const GAP = GUTTER - 6;
const HEADING = 40;
const ROW_GAP = 14;
const LAYER_GAP = 22;
const COLUMNS = 6;
const WIDTH = COLUMNS * CARD + (COLUMNS - 1) * GAP;

const layers = LAYERS.map((layer) => ({
  layer,
  members: company.entities.filter((e) => e.layer === layer).sort((a, b) => a.column - b.column || a.row - b.row),
})).filter(({ members }) => members.length > 0);

const tops = new Map<PlacedEntity['layer'], number>();
let height = 0;
for (const { layer, members } of layers) {
  tops.set(layer, height + HEADING);
  const rows = Math.max(...members.map((m) => m.row)) + 1;
  height += HEADING + rows * NODE_HEIGHT + (rows - 1) * ROW_GAP + LAYER_GAP;
}
height -= LAYER_GAP;

export const renderHeadline = ({ headline }: Answer) =>
  // A name such as orders-db must not break at its hyphen.
  headline
    .map((part) =>
      typeof part === 'string'
        ? escape(part).replace(/\S+-\S+/g, '<span class="whole">$&</span>')
        : `<em class="tone-${part.tone}">${escape(part.text)}</em>`,
    )
    .join('');

export const renderGroups = ({ groups }: Answer) =>
  groups
    .map(
      ({ tone, title, note, rows }) => `<section class="group tone-${tone}">
<h3>${title}${rows.length > 0 ? ` <span>${rows.length}</span>` : ''}</h3>
<p>${escape(note)}</p>
${rows.length > 0 ? `<ul>${rows.map(({ name, note: how, severity }) => `<li><strong>${escape(name)}</strong>${severity ? ` <span class="severity ${severity}">${severity}</span>` : ''} <span class="how">${escape(how)}</span></li>`).join('')}</ul>` : ''}
</section>`,
    )
    .join('\n');

function renderLinks({ links }: Answer): string {
  const placed = new Map(
    company.entities.map((e) => [
      e.id,
      { x: e.column * (CARD + GAP), y: tops.get(e.layer)! + e.row * (NODE_HEIGHT + ROW_GAP) + NODE_HEIGHT / 2 },
    ]),
  );
  const paths = company.links.map(({ id, from, to }) => {
    const [a, b] = [placed.get(from)!, placed.get(to)!];
    const path = routeLink(from, to, a.x + CARD, a.y, b.x, b.y).replace(/\d+\.\d+/g, (n) =>
      String(Math.round(Number(n) * 10) / 10),
    );
    return {
      html: `<path data-link="${escape(id)}" data-tone="${links.get(id) ?? 'plain'}" d="${path}"/>`,
      active: links.has(id),
    };
  });
  return `<svg class="links" viewBox="0 0 ${WIDTH} ${height}" height="${height}" preserveAspectRatio="none" aria-hidden="true" focusable="false">${paths
    .sort((a, b) => Number(a.active) - Number(b.active))
    .map((p) => p.html)
    .join('')}</svg>`;
}

/** The whole section, with its first answer, so that it reads the same without JavaScript. */
export function renderProof(iconOf: (kind: Kind) => string): string {
  const first = answer(START.id, START.question);
  const node = ({ id, kind, name, status, column, row }: PlacedEntity) => {
    const tone = first.tones.get(id) ?? 'plain';
    return `<label class="node c${column} r${row}" data-node="${escape(id)}" data-tone="${tone}"><input type="radio" name="entity" value="${escape(id)}"${id === START.id ? ' checked' : ''}><svg class="icon" width="16" height="16" aria-hidden="true"><use href="#${iconOf(kind)}"/></svg><span class="node-text"><span class="node-name">${escape(name)}</span> <span class="node-note"><span class="node-kind">${KINDS[kind].label}</span> <span class="node-state">${TONE_WORDS[tone]}</span>${status === 'down' ? ' <span class="node-status">down</span>' : ''}</span></span></label>`;
  };
  return `<div class="proof" data-proof>
<div class="wrap proof-head">
<div class="proof-bar">
<h2 id="proof-title" data-headline aria-live="polite" aria-atomic="true">${renderHeadline(first)}</h2>
<fieldset class="questions" disabled data-controls><legend class="visually-hidden">What to show</legend>${Object.entries(
    QUESTIONS,
  )
    .map(
      ([key, name]) =>
        `<label><input type="radio" name="question" value="${key}"${key === START.question ? ' checked' : ''}><span>${name}</span></label>`,
    )
    .join('')}</fieldset>
<a class="proof-jump" href="#proof-list">See who and why, below the map</a>
</div>
<p class="proof-intro">This shop has two web servers and two copies of its API. Still, one virtual machine takes it down: app-01. Pick anything else on the map.</p>
</div>
<div class="canvas">
<fieldset class="wrap map" disabled data-controls><legend class="visually-hidden">Pick something on the map of the example company</legend>
${renderLinks(first)}
${layers.map(({ layer, members }) => `<div class="layer"><p class="layer-name">${LAYER_NAMES[layer]} <span>${members.length}</span></p><div class="layer-nodes">${members.map(node).join('')}</div></div>`).join('\n')}
</fieldset>
</div>
<div class="wrap groups" id="proof-list" data-groups>${renderGroups(first)}</div>
</div>`;
}
