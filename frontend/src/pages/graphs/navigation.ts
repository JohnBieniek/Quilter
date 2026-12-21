import type { Board, Candidate, Part } from "../demo/model";

type Review = NonNullable<Candidate["graph"]>;
type Point = [number, number];

// The converted keyboard has contact positions but no physical pin numbers.
// Use the same top-to-bottom, then left-to-right IDs as the uploaded graph.
export function keyboardGraph(source: string) {
  const data = JSON.parse(source);
  for (const layout of data.candidates as Candidate[]) {
    const contacts = new Map(layout.components.map(p => [p.id, new Map<string, { point: Point; net: string }>()]));
    for (const trace of layout.traces) {
      trace.owners?.forEach((owner, i) => {
        const point = trace.points[i];
        if (owner) contacts.get(owner)!.set(point.join(","), { point, net: trace.net });
      });
    }
    for (const part of layout.components) {
      const pins = [...contacts.get(part.id)!.values()]
        .sort((a,b) => a.point[1]-b.point[1] || a.point[0]-b.point[0])
        .map((pin, i) => ({ id: String(i+1), ...pin }));
      if (pins.length) Object.assign(part, { pins });
    }
  }
  return JSON.stringify(data, null, 2);
}

export function family(net: string) {
  if (/^N-/i.test(net)) return "N-";
  return net.split("/").find(Boolean) ?? net;
}

export function groupBy<T>(items: T[], key: (item: T) => string) {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const name = key(item);
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name)!.push(item);
  }
  return groups;
}

const collator = new Intl.Collator("en", { numeric: true, sensitivity: "base" });
export function browse(parts: Part[], review: Review, showNets: boolean, query: string,
  alphabetical: boolean, grouped: boolean) {
  const memberships = new Map(parts.map(p => [p.id, new Set<string>()]));
  for (const {name, contacts} of review.nets) {
    for (const [owner] of contacts) memberships.get(owner)?.add(family(name));
  }
  for (const pad of review.pads) {
    if (pad.net) memberships.get(pad.owner)?.add(family(pad.net));
  }
  const filter = query.trim().toLowerCase();
  const entries = showNets
    ? review.nets.map(n => ({ id: n.name, type: "", groups: [family(n.name)] }))
    : parts.map(p => ({ id: p.id, type: p.type, groups: [...memberships.get(p.id)!] }));
  const matches = entries.filter(e => [e.id, e.type].some(s => s.toLowerCase().includes(filter)));
  if (alphabetical) matches.sort((a, b) => collator.compare(a.id, b.id));
  const rows = matches.flatMap(entry => {
    const names = grouped && !filter ? entry.groups.length ? entry.groups : ["Unassigned"] : ["All"];
    return names.map(group => ({ ...entry, group }));
  });
  const sections = [...groupBy(rows, row => row.group)];
  if (alphabetical) sections.sort(([a], [b]) => collator.compare(a, b));
  return { sections, count: matches.length };
}

export type Camera = { x: number; y: number; zoom: number };
export const maxZoom = 64;

export function fit(board: Board): Camera {
  return { x: board.width/2, y: board.height/2, zoom: 1 };
}

export function constrain(board: Board, camera: Camera) {
  const { zoom } = camera;
  const clamp = (n: number, size: number) => {
    const half = size / (2*zoom);
    return Math.max(half, Math.min(size-half, n));
  };
  return { x: clamp(camera.x, board.width), y: clamp(camera.y, board.height), zoom };
}

export function zoomAt(board: Board, camera: Camera, factor: number, anchor: { x: number; y: number } = camera) {
  const zoom = Math.min(maxZoom, Math.max(1, camera.zoom * factor));
  const ratio = camera.zoom / zoom;
  return constrain(board, {
    x: anchor.x + (camera.x-anchor.x)*ratio,
    y: anchor.y + (camera.y-anchor.y)*ratio,
    zoom,
  });
}
