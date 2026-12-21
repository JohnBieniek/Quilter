import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { connections, groundPath, length, move, moveCorner, optimize, redraw } from "./placement.ts";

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

test("the selected ground route follows the pad and shared junction after edits", () => {
  const { board, candidates: [layout] } = sample("power");
  const i = layout.traces.findIndex(t => t.net === "GND");
  layout.groundTree = [[i, 0, null], [i, 1, 0], [i, 2, 1], [i+1, 0, 2]];
  const part = layout.components.find(p => p.id === "U1");
  part.groundNode = 3;
  const edited = moveCorner(board, connections(layout), i, 2, 31, 32);
  const parts = layout.components.map(p => p === part ? move(board, p, 23, 11) : p);
  const result = redraw(layout, edited, parts);
  assert.deepEqual(groundPath(result, part), [[31,24],[31,32],[16,29],[9,22]]);
  assert.deepEqual(groundPath(result, { ...part, groundNode: null }), []);
  assert.equal(result.errors, result.overlaps.length);
});

// Exercise inferred taps on legacy layouts without an explicit junction.
function withoutJunction(name) {
  const data = sample(name);
  const trunk = data.candidates[0].traces.find(t => t.net === "GND");
  trunk.points.splice(2, 1);
  trunk.owners.splice(2, 1);
  return data;
}

for (const name of ["power", "sensor"]) {
  test(`${name} GND branch stays on its original segment through drag and optimization`, () => {
    const { board, candidates: [layout] } = withoutJunction(name);
    const anchors = connections(layout);
    const [trunk, branch] = layout.traces.filter(t => t.net === "GND");
    const fraction = (branch.points[1][0] - trunk.points[1][0]) /
      (trunk.points[2][0] - trunk.points[1][0]);
    const dragged = layout.components.map(p => p.id === "C2" ? move(board, p, 24, 2) : p);
    for (const parts of [dragged, optimize(board, layout, anchors)]) {
      const result = redraw(layout, anchors, parts);
      const [main, spur] = result.traces.filter(t => t.net === "GND");
      const [, [x, y], [u, v]] = main.points;
      const [, [px, py]] = spur.points;
      assert.ok(Math.abs(px - (x + fraction * (u - x))) < 1e-9);
      assert.ok(Math.abs(py - (y + fraction * (v - y))) < 1e-9);
    }
  });
}

test("a different net, layer or near miss does not create a junction", () => {
  const { board, candidates: [layout] } = withoutJunction("power");
  const branch = layout.traces.at(-1);
  layout.traces.push({ ...branch, net: "VIN" }, { ...branch, layer: "top" },
    { ...branch, points: [[30,24], [30,29.001]] });
  const parts = layout.components.map(p => p.id === "C2" ? move(board, p, 24, 2) : p);
  const result = redraw(layout, connections(layout), parts);
  assert.deepEqual(result.traces.slice(-3), layout.traces.slice(-3));
});

test("moving a Power Module bend keeps the GND tap through optimization", () => {
  const { board, candidates: [layout] } = withoutJunction("power");
  layout.overlaps = [["U1", "R1"]];
  layout.errors = 1;
  const paths = connections(layout);
  const i = layout.traces.findIndex(t => t.net === "GND");
  const edited = moveCorner(board, paths, i, 2, 52, 32);
  const preview = redraw(layout, edited, layout.components);
  for (const parts of [layout.components, optimize(board, preview, edited)]) {
    const result = redraw(layout, edited, parts);
    const [, [x, y], bend] = result.traces[i].points;
    assert.deepEqual(bend, [52, 32]);
    const [u, v] = result.traces[i+1].points[1];
    assert.ok(Math.abs(u - x - (52-x)*14/44) < 1e-9);
    assert.ok(Math.abs(v - y - (32-y)*14/44) < 1e-9);
  }
  assert.deepEqual(redraw(layout, paths, layout.components), layout);
  assert.equal(moveCorner(board, paths, i, 0, 1, 1), paths);
  assert.equal(moveCorner(board, paths, i, 1, 1, 1), paths);
});

test("shared bends and branches move together within bounds on their own layer", () => {
  const { board, candidates: [layout] } = sample("power");
  layout.components = [];
  const trace = { net: "GND", layer: "bottom", points: [[1,1],[5,1],[9,1],[12,5]] };
  const branch = { ...trace, points: [[5,1],[5,8]] };
  layout.traces = [trace, branch, { ...branch, layer: "top" },
    { ...trace, points: [[7,1],[7,8]] }];
  const paths = moveCorner(board, connections(layout), 0, 1, -1, 38);
  const result = redraw(layout, paths, []);
  assert.deepEqual(result.traces[0].points[1], [0,36]);
  assert.deepEqual(result.traces[1].points[0], [0,36]);
  assert.deepEqual(result.traces[2].points[0], [5,1]);
  assert.deepEqual(result.traces[3].points[0], [4.5,18.5]);
});
