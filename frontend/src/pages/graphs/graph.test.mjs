import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { length } from "../demo/placement.ts";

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
