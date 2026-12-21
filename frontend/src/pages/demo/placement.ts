import type { Board, Candidate, Part } from "./model";

type Point = [number, number];
type Anchor = { owner: number; x: number; y: number };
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
  const first = footprint(a), second = footprint(b);
  return mm(Math.max(a.x - b.x - second.w, b.x - a.x - first.w,
    a.y - b.y - second.h, b.y - a.y - first.h));
}

// Infer once from the input. An exact edge contact wins ambiguous matches,
// then the closest centre. Unattached bends stay in board coordinates.
export function connections(layout: Candidate) {
  const boxes = layout.components.map(footprint);
  function anchor([x, y]: Point): Anchor {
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
  return layout.traces.map(trace => trace.points.map(anchor));
}

function position(a: Anchor, parts: Part[]): Point {
  const part = parts[a.owner];
  return [mm(a.x + (part?.x ?? 0)), mm(a.y + (part?.y ?? 0))];
}

function distance([x, y]: Point, [u, v]: Point) {
  return Math.hypot(x - u, y - v);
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
      if (a.owner === b.owner) continue;
      incident[a.owner]?.push([a, b]);
      incident[b.owner]?.push([a, b]);
    }
  }
  const spacing = Math.min(1, Math.min(board.width, board.height) / 40);
  const order = parts.map((_, i) => i).sort((i, j) =>
    parts[i].width * parts[i].height - parts[j].width * parts[j].height);
  for (let step = Math.max(board.width, board.height) / 8; step >= spacing / 8; step /= 2) {
    for (const i of order) {
      const start = parts[i];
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
