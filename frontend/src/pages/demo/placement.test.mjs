import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { connections, length, move, optimize, redraw } from "./placement.ts";

function sample(name) {
  const data = JSON.parse(readFileSync(new URL(`./examples/${name}.json`, import.meta.url), "utf8"));
  for (const candidate of data.candidates) {
    for (const part of candidate.components) part.rotation ??= 0;
    candidate.overlaps = [];
    candidate.errors = 0;
  }
  return data;
}

for (const name of ["motor", "sensor", "power"]) {
  const { board, candidates } = sample(name);
  for (const source of candidates) {
    test(`${name} ${source.id} optimizes within bounds and clears collisions`, () => {
      const anchors = connections(source);
      const original = redraw(source, anchors, source.components);
      assert.equal(original.errors, name === "power" || source.id === "B" ? 1 : 0);
      const parts = optimize(board, original, anchors);
      const result = redraw(original, anchors, parts);
      assert.equal(result.errors, 0);
      assert.deepEqual(result.overlaps, []);
      for (const p of parts) assert.deepEqual(move(board, p, p.x, p.y), p);
      if (!original.errors) assert.ok(length(result) <= length(original));
      assert.deepEqual(redraw(original, anchors, original.components), original);
      console.log(name, source.id, length(original), "→", length(result), "mm");
    });
  }
}

test("drag keeps offsets, uses rotated bounds and leaves other paths alone", () => {
  const { board, candidates } = sample("motor");
  const layout = candidates[2];
  const anchors = connections(layout);
  const parts = layout.components.map(p => p.id === "Y1" ? move(board, p, 110, 70) : p);
  const result = redraw(layout, anchors, parts);
  assert.deepEqual(result.traces[2].points, [[92,55],[39,28]]);
  assert.deepEqual(result.traces[3].points, [[92,59],[39,32]]);
  assert.deepEqual(result.traces[0], layout.traces[0]);
  assert.deepEqual(layout.traces[2].points, [[28,28],[39,28]]);
});

test("moving across another part preserves ownership and updates conflicts", () => {
  const { board, candidates } = sample("motor");
  const layout = candidates[0];
  const anchors = connections(layout);
  const parts = layout.components.map(p => p.id === "Y1" ? move(board, p, 39, 25) : p);
  const result = redraw(layout, anchors, parts);
  assert.deepEqual(result.overlaps, [["U1", "Y1"]]);
  assert.deepEqual(result.traces[2].points, [[42,28],[39,28]]);
  assert.deepEqual(redraw(layout, anchors, layout.components), layout);
});
