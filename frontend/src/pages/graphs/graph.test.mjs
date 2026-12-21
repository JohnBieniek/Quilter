import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { length } from "../demo/placement.ts";
import { browse, constrain, family, fit, groupBy, keyboardGraph, maxZoom, zoomAt } from "./navigation.ts";

test("schematic preserves all seven nets, both link pins and ground junctions", () => {
  const { candidates: [graph] } = JSON.parse(readFileSync(new URL("./schematic.json", import.meta.url)));
  const pins = new Map(graph.components.map(p => [p.id, []]));
  for (const trace of graph.traces) {
    trace.owners.forEach((id, i) => {
      if (id) pins.get(id).push(trace.pins?.[i] ?? trace.net);
    });
  }
  for (const list of pins.values()) list.sort();
  assert.deepEqual(Object.fromEntries(pins), {
    MY_CONNECTOR: ["IO+", "IO-", "RNM", "SENS", "U1.1"],
    MY_IC: ["GND", "IO+", "IO-", "PWR", "PWR"],
    MY_COMP_01: ["GND", "PWR", "PWR", "RNM", "SENS"],
    MY_COMP_02: ["GND", "GND", "PWR", "U2.1"],
  });
  assert.equal(new Set(graph.traces.map(t => t.net)).size, 7);
  const [rail, first, second] = graph.traces.filter(t => t.net === "GND");
  assert.deepEqual(rail.points.slice(1, 3), [first.points.at(-1), second.points.at(-1)]);
  assert.equal(length(graph), graph.traceLength);
});

test("the diagram independently declares each required pin including repeated supply contacts", () => {
  const { candidates: [layout] } = JSON.parse(readFileSync(new URL("./schematic.json", import.meta.url)));
  assert.equal(layout.components.flatMap(p => p.pins).length, 19);
  for (const part of layout.components) {
    assert.equal(new Set(part.pins.map(p => p.id)).size, part.pins.length);
    for (const pin of part.pins) {
      assert.ok(layout.traces.some(t => t.net === pin.net && t.points.some(([x,y], i) =>
        t.owners[i] === part.id && pin.point[0] === x && pin.point[1] === y)));
    }
  }
});


const keyboard = JSON.parse(keyboardGraph(readFileSync(new URL("../demo/real/keyboard.json", import.meta.url), "utf8")));
const [layout] = keyboard.candidates;
const review = { pads: layout.components.flatMap(part => part.pins.map(pin => ({ ...pin, owner: part.id }))),
  nets: [...new Set(layout.traces.map(t => t.net))].map(name => ({ name, contacts: [] })) };

test("keyboard preserves unique contacts and groups by all connected net families", () => {
  assert.equal(layout.components.length, 194);
  assert.equal(review.pads.length, 462);
  assert.equal(review.nets.length, 121);
  const {sections, count} = browse(layout.components, review, false, "", false, true);
  assert.equal(count, 194);
  const groups = new Map(sections);
  for (const name of ["Matrix", "N-", "GND"]) {
    assert.equal(groups.get(name).filter(row => row.id === "IC1").length, 1);
  }
  assert.equal(family("/Matrix/row3"), "Matrix");
  assert.equal(family("N-0000050"), "N-");
  const nets = browse(layout.components, review, true, "", false, true);
  assert.equal(new Map(nets.sections).get("Matrix").length, 22);
});

test("search and natural sorting preserve source order when reset", () => {
  const ids = (query, alpha) => browse(layout.components, review, false, query, alpha, false)
    .sections.flatMap(([, rows]) => rows.map(r => r.id));
  assert.deepEqual(ids(" ic1 ", true), ["IC1"]);
  assert.deepEqual(ids("atmega", false), ["IC1"]);
  assert.deepEqual(ids("nonexistent", false), []);
  assert.deepEqual(ids("S3:", true).slice(0,3), ["S3:1","S3:2","S3:3"]);
  assert.deepEqual(ids("", false), layout.components.map(p => p.id));
});

test("identical errors share a heading while retaining each affected pin", () => {
  const issues = [{pin: "A", message: "Open"}, {pin: "B", message: "Missing"}, {pin: "C", message: "Open"}];
  const groups = groupBy(issues, issue => issue.message);
  assert.equal(groups.size, 2);
  assert.deepEqual(groups.get("Open").map(issue => issue.pin), ["A", "C"]);
});

test("zoom keeps the left cluster under the pointer and pan stays on the keyboard", () => {
  const board = keyboard.board, start = fit(board);
  const cursor = { x: 28, y: 41 };
  const close = zoomAt(board, start, 8, cursor);
  assert.ok(Math.abs((cursor.x-close.x)*close.zoom - (cursor.x-start.x)) < 1e-9);
  assert.ok(Math.abs((cursor.y-close.y)*close.zoom - (cursor.y-start.y)) < 1e-9);
  const edge = constrain(board, { ...close, x: -100, y: 500 });
  assert.equal(edge.x, board.width / 16);
  assert.equal(edge.y, board.height - board.height / 16);
  assert.equal(zoomAt(board, close, 100).zoom, maxZoom);
  assert.deepEqual(zoomAt(board, close, .01), start);
});
