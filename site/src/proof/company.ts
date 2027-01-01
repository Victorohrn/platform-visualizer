import type { Access } from '../../../src/shared/access.ts';
import type { Entity, Layer, Link } from '../../../src/shared/model.ts';

/** The made-up company of examples/company.yaml, as the real server reports it. scripts/snapshot.ts writes it. */
export interface Company {
  entities: PlacedEntity[];
  links: Omit<Link, 'sources' | 'detail'>[];
  access: Access;
}

export interface PlacedEntity extends Pick<Entity, 'id' | 'kind' | 'name' | 'group' | 'status'> {
  layer: Layer;
  column: number;
  row: number;
}
