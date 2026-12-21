import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { explain } from "./explanations.ts";
import { connections, editable, length, move, moveCorner, optimize, redraw } from "./placement.ts";

for (const [name, count, segments, vias] of [
  ["usb", 48, 521, 24], ["servo", 55, 372, 18],
  ["solar", 65, 350, 85], ["keyboard", 194, 1212, 53],
]) {
  test(name + " retains the source routing and supports edits", () => {
    const { board, candidates: [layout] } = JSON.parse(readFileSync(new URL(`./real/${name}.json`, import.meta.url)));
    const { components, traces } = layout;
    assert.equal(components.length, count);
    assert.equal(layout.viaCount, vias);
    assert.equal(traces.reduce((n, t) => n + t.points.length - 1, 0), segments);
    assert.equal(length(layout), layout.traceLength);
    assert.equal(new Set(traces.map(t => t.layer)).size, 2);
    assert.notEqual(explain(board, layout, true), explain(board, layout, false));
    for (const part of components) assert.doesNotMatch(explain(board, layout, true, part), /unknown|by its footprint/);
    const anchors = connections(layout);
    const original = redraw({ ...layout, overlaps: [], errors: 0 }, anchors, components);
    assert.deepEqual(original.traces, traces);
    const parts = optimize(board, original, anchors);
    const result = redraw(original, anchors, parts);
    assert.ok(result.errors <= original.errors);
    for (const part of parts) assert.deepEqual(move(board, part, part.x, part.y), part);
    const i = traces.findIndex(t => t.owners.some(Boolean));
    const j = traces[i].owners.findIndex(Boolean);
    const owner = traces[i].owners[j];
    const moved = components.map(p => p.id === owner ? move(board, p, p.x > 1 ? 0 : 2, p.y) : p);
    assert.notDeepEqual(redraw(original, anchors, moved).traces[i].points[j], traces[i].points[j]);
    const k = anchors.findIndex(path => path.some((_, n) => editable(path, n)));
    const n = anchors[k].findIndex((_, index) => editable(anchors[k], index));
    const changed = moveCorner(board, anchors, k, n, 1, 2);
    assert.deepEqual(redraw(original, changed, components).traces[k].points[n], [1, 2]);
    assert.deepEqual(redraw(original, anchors, components), original);
  });
}
