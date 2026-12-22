import { memo, useEffect, useMemo, useRef } from 'react';
import {
  BaseEdge, Controls, Handle, MiniMap, Position, ReactFlow, ReactFlowProvider, ViewportPortal, useReactFlow,
  type Edge, type EdgeProps, type Node, type NodeProps,
} from '@xyflow/react';
import type { Impact } from '../shared/analysis.ts';
import { KINDS, type Entity, type Layer, type Link } from '../shared/model.ts';
import { KIND_ICONS } from './icons.tsx';
import { GUTTER, layOut, NODE_HEIGHT, NODE_WIDTH, routeLink, ROW_GAP } from './layout.ts';

export type Highlight =
  | { question: 'links'; selected: string; needs: Map<string, number>; neededBy: Map<string, number> }
  | { question: 'failure'; selected: string; impact: Map<string, Impact> };

type Tone = 'plain' | 'faded' | 'selected' | 'needs' | 'needed-by' | 'both' | 'down' | 'at-risk' | 'failed';

type EntityNode = Node<{ entity: Entity; tone: Tone }, 'entity'>;
type LinkEdge = Edge<{ link: Link; tone: Tone }, 'link'>;

const LAYER_NAMES: Record<Layer, string> = { application: 'Applications', server: 'Servers', network: 'Networks', external: 'Outside' };

/** Below this, names on the cards are too small to read. */
const READABLE_ZOOM = 0.6;
/** Room above a row for the name of its layer. */
const HEADING = 64;
/** Kept free at the bottom for the zoom buttons. */
const CONTROLS = 48;

const HANDLES = [
  { type: 'target' as const, position: Position.Left, x: 0, y: NODE_HEIGHT / 2, width: 1, height: 1 },
  { type: 'source' as const, position: Position.Right, x: NODE_WIDTH, y: NODE_HEIGHT / 2, width: 1, height: 1 },
];

function entityTone(id: string, highlight: Highlight | undefined): Tone {
  if (!highlight) return 'plain';
  if (highlight.question === 'failure') {
    if (id === highlight.selected) return 'failed';
    const impact = highlight.impact.get(id);
    return impact === 'down' ? 'down' : impact === 'at_risk' ? 'at-risk' : 'faded';
  }
  if (id === highlight.selected) return 'selected';
  const needs = highlight.needs.has(id);
  const neededBy = highlight.neededBy.has(id);
  return needs && neededBy ? 'both' : needs ? 'needs' : neededBy ? 'needed-by' : 'faded';
}

function linkTone({ from, to }: Link, highlight: Highlight | undefined): Tone {
  if (!highlight) return 'plain';
  const { selected } = highlight;
  if (highlight.question === 'failure') {
    const hit = (id: string) => id === selected || highlight.impact.has(id);
    if (!hit(from) || !hit(to) || from === selected) return 'faded';
    return highlight.impact.get(from) === 'down' && (to === selected || highlight.impact.get(to) === 'down') ? 'down' : 'at-risk';
  }
  if ((from === selected || highlight.needs.has(from)) && highlight.needs.has(to)) return 'needs';
  if ((to === selected || highlight.neededBy.has(to)) && highlight.neededBy.has(from)) return 'needed-by';
  return 'faded';
}

const TONE_WORDS: Partial<Record<Tone, string>> = {
  selected: 'selected', needs: 'depended on by the selection', 'needed-by': 'depends on the selection', both: 'depends on the selection and is depended on by it',
  down: 'goes down', 'at-risk': 'at risk', failed: 'failed',
};

const EntityCard = memo(function EntityCard({ data: { entity, tone } }: NodeProps<EntityNode>) {
  const Icon = KIND_ICONS[entity.kind];
  const kind = KINDS[entity.kind].label;
  const context = entity.group ?? entity.addresses.find((a) => a !== entity.name) ?? (entity.ports.length > 0 ? `port ${entity.ports[0]}` : undefined);
  return (
    <>
      <Handle type="target" position={Position.Left} isConnectable={false} />
      <button type="button" className={`card ${tone}`} title={entity.name}>
        <Icon size={18} strokeWidth={1.75} aria-hidden />
        <span className="card-text">
          <span className="card-name">{entity.name}</span>
          <span className="card-context">{kind}{context && ` · ${context}`}</span>
        </span>
        {entity.status === 'down' && <span className="card-down">Down</span>}
        {TONE_WORDS[tone] && <span className="visually-hidden">, {TONE_WORDS[tone]}</span>}
      </button>
      <Handle type="source" position={Position.Right} isConnectable={false} />
    </>
  );
});

const LinkLine = memo(function LinkLine({ id, sourceX, sourceY, targetX, targetY, data }: EdgeProps<LinkEdge>) {
  const path = routeLink(data!.link.from, data!.link.to, sourceX, sourceY, targetX, targetY);
  return <BaseEdge id={id} path={path} interactionWidth={0} className={`link ${data!.tone} ${data!.link.evidence}`} />;
});

const nodeTypes = { entity: EntityCard };
const edgeTypes = { link: LinkLine };

interface Props {
  entities: Entity[];
  links: Link[];
  highlight: Highlight | undefined;
  onSelect(id: string | undefined): void;
}

export function InfrastructureMap(props: Props) {
  return (
    <ReactFlowProvider>
      <MapView {...props} />
    </ReactFlowProvider>
  );
}

function MapView({ entities, links, highlight, onSelect }: Props) {
  const flow = useReactFlow<EntityNode, LinkEdge>();
  const layout = useMemo(() => layOut(entities, links), [entities, links]);

  const nodes = useMemo(
    () =>
      entities.map((entity): EntityNode => ({
        id: entity.id, type: 'entity', position: layout.positions.get(entity.id)!, width: NODE_WIDTH, height: NODE_HEIGHT, handles: HANDLES,
        data: { entity, tone: entityTone(entity.id, highlight) },
      })),
    [entities, layout, highlight],
  );
  const edges = useMemo(
    () =>
      links.map((link): LinkEdge => {
        const tone = linkTone(link, highlight);
        return { id: link.id, type: 'link', source: link.from, target: link.to, zIndex: tone === 'plain' || tone === 'faded' ? 0 : 1, data: { link, tone } };
      }),
    [links, highlight],
  );

  const map = useRef<HTMLDivElement>(null);

  /** Centres what `ids` cover, unless that would make it too small to read. */
  const frame = (ids: Iterable<string>): boolean => {
    const pane = map.current?.getBoundingClientRect();
    const points = [...ids].flatMap((id) => layout.positions.get(id) ?? []);
    if (!pane || points.length === 0) return false;
    const left = Math.min(...points.map((p) => p.x)) - GUTTER;
    const right = Math.max(...points.map((p) => p.x)) + NODE_WIDTH + GUTTER;
    const top = Math.min(...points.map((p) => p.y)) - HEADING;
    const bottom = Math.max(...points.map((p) => p.y)) + NODE_HEIGHT + ROW_GAP;
    const height = pane.height - CONTROLS;
    const zoom = Math.min(pane.width / (right - left), height / (bottom - top), 1.1);
    if (zoom < READABLE_ZOOM) return false;
    void flow.setViewport({ x: pane.width / 2 - ((left + right) / 2) * zoom, y: height / 2 - ((top + bottom) / 2) * zoom, zoom }, { duration: 300 });
    return true;
  };

  const centre = (id: string) => {
    const pane = map.current?.getBoundingClientRect();
    const own = layout.positions.get(id);
    if (!pane || !own) return;
    const zoom = Math.max(flow.getZoom(), READABLE_ZOOM);
    void flow.setViewport({ x: pane.width / 2 - (own.x + NODE_WIDTH / 2) * zoom, y: pane.height / 2 - (own.y + NODE_HEIGHT / 2) * zoom, zoom }, { duration: 300 });
  };

  const isVisible = (id: string) => {
    const pane = map.current?.getBoundingClientRect();
    const own = layout.positions.get(id);
    if (!pane || !own) return false;
    const { x, y, zoom } = flow.getViewport();
    const left = own.x * zoom + x;
    const top = own.y * zoom + y;
    return left >= 0 && top >= 0 && left + NODE_WIDTH * zoom <= pane.width && top + NODE_HEIGHT * zoom <= pane.height;
  };

  const selected = highlight?.selected;
  const shape = [...layout.positions.keys()].join('\n');
  useEffect(() => {
    if (frame(layout.positions.keys())) return;
    // Too much for one screen. Stay with the selection, or start at the top left.
    if (selected) centre(selected);
    else void flow.setViewport({ x: GUTTER * READABLE_ZOOM, y: HEADING * READABLE_ZOOM, zoom: READABLE_ZOOM });
    // Runs when other things are shown, not when they only changed.
  }, [flow, shape]);

  // Opening the panel narrows the map, so frame everything the selection concerns. After that, a
  // new selection only moves the map when it would otherwise be out of sight.
  const previous = useRef<string>(undefined);
  useEffect(() => {
    const opening = previous.current === undefined;
    previous.current = selected;
    if (!selected || !highlight || (!opening && isVisible(selected))) return;
    const concerned = highlight.question === 'failure' ? highlight.impact.keys() : [...highlight.needs.keys(), ...highlight.neededBy.keys()];
    if (!frame([selected, ...concerned]) && !isVisible(selected)) centre(selected);
  }, [flow, selected]);

  return (
    <div className="map" ref={map}>
      <ReactFlow
        aria-label="Infrastructure map"
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        onNodeClick={(_, node) => onSelect(node.id)}
        onPaneClick={() => onSelect(undefined)}
        nodesDraggable={false}
        nodesConnectable={false}
        nodesFocusable={false}
        edgesFocusable={false}
        elementsSelectable={false}
        onlyRenderVisibleElements={entities.length > 200}
        minZoom={0.05}
        maxZoom={2}
        zoomOnDoubleClick={false}
      >
        <ViewportPortal>
          {layout.bands.map((band) => (
            <div key={band.layer} className="band" style={{ transform: `translate(0, ${band.y - 44}px)` }}>
              <strong>{LAYER_NAMES[band.layer]}</strong> <span>{band.count}</span>
            </div>
          ))}
        </ViewportPortal>
        <Controls showInteractive={false} position="bottom-left" orientation="horizontal" />
        {entities.length > 60 && <MiniMap pannable zoomable position="bottom-right" nodeClassName={(node) => `mini ${(node as EntityNode).data.tone}`} />}
      </ReactFlow>
    </div>
  );
}
