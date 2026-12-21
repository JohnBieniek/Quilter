import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { explain } from "./explanations.ts";

for (const [name, topic, role] of [
  ["motor", /motor/, /pulses/],
  ["sensor", /air measurements/, /readings/],
  ["power", /regulated output/, /switches current/],
]) {
  test(`${name} has a board overview and distinct descriptions for every part`, () => {
    const { board, candidates } = JSON.parse(readFileSync(new URL(`./examples/${name}.json`, import.meta.url)));
    for (const layout of candidates) {
      assert.match(explain(board, layout, true), topic);
      const roles = new Set();
      for (const part of layout.components) {
        const description = explain(board, layout, true, part);
        assert.notEqual(description, explain(board, layout, false, part));
        if (part.id === "U1") assert.match(description, role);
        roles.add(description);
      }
      assert.equal(roles.size, layout.components.length);
    }
  });
}

test("custom boards with familiar names and IDs use only the supplied type", () => {
  const board = { name: "Motor Controller" };
  const layout = { components: [], traces: [] };
  assert.match(explain(board, layout, false), /printed circuit board/);
  assert.match(explain(board, layout, false, { id: "U1", type: "LED" }), /emits light/);
  assert.match(explain(board, layout, false, { id: "U1", type: "Custom" }), /unknown/);
});
