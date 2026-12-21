import type { Board, Candidate, Part } from "./model";

type Point = [number, number];
type Anchor = { owner: number; x: number; y: number; tap?: { segment: Segment; fraction: number } };
type Segment = [Anchor, Anchor];

const mm = (value: number) => Math.round(value * 1000) / 1000;

export function footprint(part: Part) {
  const rotated = part.rotation % 180 !== 0;
  const w = rotated ? part.height : part.width;
  const h = rotated ? part.width : part.height;
  return { w, h, cx: part.x + w / 2, cy: part.y + h / 2 };
}

export function move(board: Board, part: Part, x: number, y: number): Part {
  const { w, h } = footprint(part);
  return { ...part, x: mm(Math.max(0, Math.min(x, board.width - w))),
    y: mm(Math.max(0, Math.min(y, board.height - h))) };
}

// Positive means separated on at least one axis. Touching edges are legal.
function gap(a: Part, b: Part) {
  if ((a.side ?? "top") !== (b.side ?? "top")) return Infinity;
  const first = footprint(a), second = footprint(b);
  return mm(Math.max(a.x - b.x - second.w, b.x - a.x - first.w,
    a.y - b.y - second.h, b.y - a.y - first.h));
}

// Infer once from the input. An exact edge contact wins ambiguous matches,
// then the closest centre. Unattached bends stay in board coordinates.
export function connections(layout: Candidate) {
  const boxes = layout.components.map(footprint);
  const indices = new Map(layout.components.map((p, i) => [p.id, i]));
  function anchor([x, y]: Point, id?: string | null): Anchor {
    // Converted boards supply pad contacts. A free bend may cross a footprint.
    if (id !== undefined) {
      const owner = id === null ? -1 : indices.get(id) ?? -1;
      const part = layout.components[owner];
      return { owner, x: x - (part?.x ?? 0), y: y - (part?.y ?? 0) };
    }
    let owner = -1, best = Infinity;
    layout.components.forEach((part, i) => {
      const { w, h, cx, cy } = boxes[i];
      const inset = mm(Math.min(x - part.x, y - part.y, part.x + w - x, part.y + h - y));
      if (inset < 0) return;
      const score = (inset === 0 ? 0 : 3) + Math.abs(x - cx) / w + Math.abs(y - cy) / h;
      if (score < best) { best = score; owner = i; }
    });
    const part = layout.components[owner];
    return { owner, x: x - (part?.x ?? 0), y: y - (part?.y ?? 0) };
  }
  // Reuse original same-net vertices so dragging a corner also moves any
  // branch ending on that vertex. Later crossings never create new links.
  const vertices = new Map<string, Anchor>();
  const paths = layout.traces.map(trace => trace.points.map((point, index) => {
    const key = JSON.stringify([trace.net, trace.layer, ...point]);
    const existing = vertices.get(key);
    if (existing) return existing;
    const vertex = anchor(point, trace.owners?.[index]);
    vertices.set(key, vertex);
    return vertex;
  }));
  // A free endpoint may land inside another segment, with no vertex there.
  // Only infer direct taps on moving segments. Keep their supports independent
  // so ambiguous chains or cycles cannot introduce recursive dependencies.
  const supports = new Set<Anchor>();
  layout.traces.forEach((trace, i) => {
    for (const end of [paths[i][0], paths[i][paths[i].length - 1]]) {
      if (end.owner >= 0 || end.tap || supports.has(end)) continue;
      const x = Math.round(end.x * 1000), y = Math.round(end.y * 1000);
      layout.traces.some((other, j) => {
        if (i === j || trace.layer !== other.layer || trace.net !== other.net) return false;
        for (let k = 1; k < other.points.length; k++) {
          const a = paths[j][k-1], b = paths[j][k];
          if (a.tap || b.tap) continue;
          // Integer micrometres distinguish exact contact from a near miss.
          const ax = Math.round(other.points[k-1][0] * 1000);
          const ay = Math.round(other.points[k-1][1] * 1000);
          const dx = Math.round(other.points[k][0] * 1000) - ax;
          const dy = Math.round(other.points[k][1] * 1000) - ay;
          if ((x - ax) * dy !== (y - ay) * dx) continue;
          const fraction = dx ? (x - ax) / dx : (y - ay) / dy;
          if (!(fraction > 0 && fraction < 1)) continue;
          end.tap = { segment: [a, b], fraction };
          supports.add(a);
          supports.add(b);
          return true;
        }
        return false;
      });
    }
  });
  return paths;
}

export function editable(path: Anchor[], index: number) {
  return index > 0 && index < path.length - 1 && path[index].owner < 0 && !path[index].tap;
}

export function moveCorner(board: Board, paths: Anchor[][], trace: number, index: number,
  x: number, y: number) {
  if (!editable(paths[trace], index)) return paths;
  // Preserve shared vertex and tap references without mutating React state.
  const next = structuredClone(paths);
  const corner = next[trace][index];
  corner.x = mm(Math.max(0, Math.min(board.width, x)));
  corner.y = mm(Math.max(0, Math.min(board.height, y)));
  return next;
}

function position(a: Anchor, parts: Part[]): Point {
  if (a.tap) {
    const { segment: [start, end], fraction } = a.tap;
    const [x, y] = position(start, parts), [u, v] = position(end, parts);
    const px = x + fraction * (u - x), py = y + fraction * (v - y);
    // Preserve exact source coordinates on reset despite interpolation noise.
    if (Math.abs(px - a.x) < 1e-10 && Math.abs(py - a.y) < 1e-10) return [a.x, a.y];
    return [px, py];
  }
  const part = parts[a.owner];
  return [mm(a.x + (part?.x ?? 0)), mm(a.y + (part?.y ?? 0))];
}

function distance([x, y]: Point, [u, v]: Point) {
  return Math.hypot(x - u, y - v);
}

export function groundPath(layout: Candidate, part?: Part): Point[] {
  const path: Point[] = [];
  let node = part?.groundNode;
  while (layout.groundTree && node != null) {
    const entry: [number, number, number | null] = layout.groundTree[node];
    path.push(layout.traces[entry[0]].points[entry[1]]);
    node = entry[2];
  }
  return path;
}

export function length(layout: Candidate) {
  let total = 0;
  for (const { points } of layout.traces) {
    for (let i = 1; i < points.length; i++) total += distance(points[i-1], points[i]);
  }
  return mm(total);
}

export function redraw(original: Candidate, anchors: Anchor[][], components: Part[]): Candidate {
  const overlaps: Candidate["overlaps"] = [];
  components.forEach((part, i) => {
    for (let j = i + 1; j < components.length; j++) {
      if (gap(part, components[j]) < 0) overlaps.push([part.id, components[j].id]);
    }
  });
  const traces = original.traces.map((trace, i) => ({
    ...trace, points: anchors[i].map(a => position(a, components)),
  }));
  return { ...original, components, traces, overlaps,
    errors: original.errors - original.overlaps.length + overlaps.length };
}

// Bounded coordinate descent. Only segments incident to the moving part
// can change length. Keep clear connectors in place and prefer a small gap.
export function optimize(board: Board, layout: Candidate, anchors: Anchor[][]) {
  const parts = layout.components.slice();
  const incident: Segment[][] = parts.map(() => []);
  for (const path of anchors) {
    for (let i = 1; i < path.length; i++) {
      const a = path[i-1], b = path[i];
      if (!a.tap && !b.tap && a.owner === b.owner) continue;
      // Moving a trunk also changes the cost of every branch attached to it.
      const owners = new Set<number>();
      for (const end of [a, b]) {
        for (const support of end.tap?.segment ?? [end]) owners.add(support.owner);
      }
      for (const owner of owners) incident[owner]?.push([a, b]);
    }
  }
  const spacing = Math.min(1, Math.min(board.width, board.height) / 40);
  const order = parts.map((_, i) => i).sort((i, j) =>
    parts[i].width * parts[i].height - parts[j].width * parts[j].height);
  for (let step = Math.max(board.width, board.height) / 8; step >= spacing / 8; step /= 2) {
    for (const i of order) {
      const start = parts[i];
      // Preserve mechanical positions on imported boards.
      if (start.side && (/^(H|J|P)\d+$/.test(start.id) || start.type === "MX1A switch")) continue;
      let best = start, fewest = Infinity, cost = Infinity;
      function consider(part: Part) {
        parts[i] = part;
        let collisions = 0, score = 0;
        for (let j = 0; j < parts.length; j++) {
          if (i === j) continue;
          const d = gap(part, parts[j]);
          if (d < 0) collisions++;
          if (d < spacing) score += (spacing - d) * 10;
        }
        for (const [a, b] of incident[i]) score += distance(position(a, parts), position(b, parts));
        if (collisions < fewest || (collisions === fewest && score < cost - 1e-6)) {
          best = part;
          fewest = collisions;
          cost = score;
        }
      }
      consider(start);
      if (!fewest && (/^J\d+$/i.test(start.id) || !incident[i].length)) continue;
      for (const dx of [-step, 0, step]) {
        for (const dy of [-step, 0, step]) {
          if (dx || dy) consider(move(board, start, start.x + dx, start.y + dy));
        }
      }
      parts[i] = best;
    }
  }
  return parts;
}
