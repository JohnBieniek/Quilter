import { useEffect, useMemo, useRef, useState } from "react";
import motor from "./examples/motor.json?raw";
import sensor from "./examples/sensor.json?raw";
import power from "./examples/power.json?raw";
import usb from "./real/usb.json?raw";
import servo from "./real/servo.json?raw";
import solar from "./real/solar.json?raw";
import keyboard from "./real/keyboard.json?raw";
import { connections, length, moveCorner, optimize, redraw } from "./placement";
import type { Design, Part } from "./model";
import { explain } from "./explanations";
import { keyboardGraph } from "../graphs/navigation";
import Graph from "../graphs/Graph";
import schematic from "../graphs/schematic.json?raw";
import Viewer from "./Viewer";
import "./demo.css";

function faultySchematic() {
  const example: Design = JSON.parse(schematic);
  const layout = example.candidates[0];
  layout.traces = layout.traces.filter(t => !(t.net === "PWR" && t.owners?.[0] === null));
  for (const trace of layout.traces) {
    if (trace.net === "SENS") trace.net = "PWR";
  }
  layout.traceLength = length(layout);
  return JSON.stringify(example, null, 2);
}
const keyboardSample = keyboardGraph(keyboard);
const graphSamples = {
  "Connector schematic": schematic, "59% keyboard": keyboardSample,
  "Missing power & wrong signal": faultySchematic(),
};
const demos = { "Motor controller": motor, "Air sensor": sensor, "Power module": power };
const boards = { "4-port USB hub": usb, "I²C servo controller": servo, "Solar charge controller": solar, "59% keyboard": keyboard };
const credits = [
  [usb, "ltomov", "4-port-usb-hub_4port-usb-hub"],
  [servo, "cherault", "16x12-bits-I2C_I2C_Servo"],
  [solar, "hwstar", "6volt-5W-solar-cc_6vleadacidsolar"],
  [keyboard, "regack", "59pct_keyboard"],
];
const archive = "https://github.com/PCBench/PCBench/tree/dec3be75cbdef74787625f9043c7391cd473bb64/PCBs/";
const limit = 1024 * 1024;

export default function Demo({ active, real = false, graphs = false }: { active: boolean; real?: boolean; graphs?: boolean }) {
  const samples: Record<string, string> = graphs ? graphSamples : real ? boards : demos;
  const initial = graphs ? schematic : real ? usb : motor;
  const initialized = useRef(false);
  const file = useRef<HTMLInputElement>(null);
  const [source, setSource] = useState(initial);
  const credit = credits.find(([text]) => text === (source === keyboardSample ? keyboard : source));
  const [result, setResult] = useState<Design>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState(false);
  const [copyStatus, setCopyStatus] = useState("");

  async function submit(input: File | string) {
    setBusy(true);
    setResult(undefined);
    setError("");
    setCopyStatus("");
    try {
      if ((typeof input === "string" ? new Blob([input]).size : input.size) > limit) {
        setError("Choose a JSON document of 1 MiB or less.");
        return;
      }
      let text: string;
      try {
        text = typeof input === "string" ? input :
          new TextDecoder("utf-8", { fatal: true }).decode(await input.arrayBuffer());
      } catch {
        setError("Could not read this file as UTF-8.");
        return;
      }
      setSource(text);
      const response = await fetch(graphs ? "/api/demo?view=graph" : "/api/demo", {
        method: "POST", mode: "same-origin", redirect: "error", cache: "no-store",
        headers: { "Content-Type": "application/json", "X-Quilter-Upload": "1" },
        body: text,
      });
      const data = await response.json();
      if (!response.ok) {
        setError(data.error || "Validation failed.");
        setEditing(true);
        return;
      }
      setResult(data);
      setEditing(false);
    } catch {
      setError("Could not reach the demo API. Check both services and try again.");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (active && !initialized.current) {
      initialized.current = true;
      void submit(initial);
    }
  }, [active, initial]);

  return <main className="demo">
    <header>
      <h1>{graphs ? "Graphs" : real ? "Real PCB layouts" : "PCB layout review"}</h1>
      <button disabled={busy} onClick={() => file.current?.click()}>↑ Upload JSON</button>
      <input type="file" hidden ref={file} accept=".json,application/json" onChange={event => {
        const input = event.target.files?.[0];
        event.target.value = "";
        if (input) void submit(input);
      }}/>
      <button className="primary" aria-expanded={editing} disabled={busy}
        onClick={() => setEditing(!editing)}>{editing ? "Close editor" : "Paste or edit JSON"}</button>
    </header>
    <div className="samples">
      <small>{graphs ? "Sample graph" : "Try a sample"}</small>
      {Object.entries(samples).map(([name, text]) =>
        <button key={name} disabled={busy} aria-pressed={source === text}
          onClick={() => submit(text)}>{name}</button>)}
    </div>
    {credit && <p className="credit">
      <a href={archive + credit[2]} target="_blank" rel="noreferrer">PCBench source ↗</a> · {credit[1]} ·
      {graphs ? " Pin IDs are inferred from trace contacts. Vias and copper pours are omitted from checks." :
        " Simplified footprints and trace centerlines. Toggle Top or Bottom to isolate a side. Copper pours and electrical checks are omitted."}
    </p>}
    {editing && <section className="editor">
      <textarea aria-label="PCB JSON" spellCheck={false} value={source} disabled={busy}
        onChange={event => {
          setSource(event.target.value);
          setError("");
          setCopyStatus("");
          setResult(undefined);
        }}/>
      <div className="tools">
        <button className="primary" disabled={busy || !source.trim()} onClick={() => submit(source)}>
          Validate & render
        </button>
        <button onClick={async () => {
          try { await navigator.clipboard.writeText(source); setCopyStatus("Copied"); }
          catch { setCopyStatus("Select the text and copy manually."); }
        }}>Copy JSON</button>
        <small role="status">{copyStatus || "UTF-8 · 1 MiB max · mm from top left"}</small>
      </div>
    </section>}
    {error && <p role="alert">{error}</p>}
    {busy && <p role="status">Checking design…</p>}
    {result && graphs && <Graph design={result} source={source}/>}
    {result && !graphs && <Review design={result} sample={Object.values(samples).includes(source)}/>}
  </main>;
}

function Review({ design: { board, candidates }, sample }: { design: Design; sample: boolean }) {
  const [index, setIndex] = useState(0);
  const [id, select] = useState("");
  const [layouts, setLayouts] = useState(candidates);
  const [status, setStatus] = useState("");
  const original = candidates[index];
  const layout = layouts[index];
  const [routes, setRoutes] = useState(() => candidates.map((): ReturnType<typeof connections> | undefined => undefined));
  const anchors = useMemo(() => routes[index] ?? connections(original), [routes, index, original]);
  const drawn = useMemo(() => length(layout), [layout]);

  function update(parts: Part[], optimized = false, route = routes[index]) {
    if (route !== routes[index]) setRoutes(routes.map((item, i) => i === index ? route : item));
    const changed = parts.some((p, i) => p.x !== original.components[i].x || p.y !== original.components[i].y);
    const next = changed || route ? redraw(original, route ?? anchors, parts) : original;
    setLayouts(layouts.map((item, i) => i === index ? next : item));
    const moved = parts.filter((p, i) => p.x !== layout.components[i].x || p.y !== layout.components[i].y);
    setStatus(optimized ? moved.length ? `Moved ${moved.length} of ${parts.length} parts` : "No improvement found" : "");
  }

  const part = layout.components.find(p => p.id === id);
  const critical = layout.components.filter(p => p.critical);
  const missing = critical.filter(p => p.groundNode == null);
  const count = layout.violations.length + layout.overlaps.length + missing.length;

  return <>
    <header>
      <h2>{board.name}</h2>
      <small>{board.width} × {board.height} mm</small>
      <small>{layout.components.length} parts</small>
      <small>{layout.traces.length} traces</small>
      <button className="primary optimize" disabled={!layout.components.length}
        onClick={() => update(optimize(board, layout, anchors), true)}>Optimize placement</button>
      <button disabled={layout === original} onClick={() => {
        setRoutes(routes.map((item, i) => i === index ? undefined : item));
        setLayouts(layouts.map((item, i) => i === index ? original : item));
        setStatus("");
      }}>Reset layout</button>
    </header>
    <div className="workspace">
      <section className="panel">
        <h3>Candidates · {candidates.length}</h3>
        {layouts.map((candidate, i) =>
          <button className="candidate" key={candidate.id} aria-pressed={index === i}
            onClick={() => { setIndex(i); select(""); setStatus(""); }}>
            <b>Layout {candidate.id}</b>
            <span className={candidate.errors ? "bad" : "ok"}>
              {candidate.errors} {candidate.errors === 1 ? "error" : "errors"}
            </span>
            <div>{candidate !== candidates[i] && "Edited · "}
              {candidate.routingCompletion === null ? "Routing unverified" : candidate.routingCompletion + "% routed"}
            </div>
            {candidate.routingCompletion !== null && <progress value={candidate.routingCompletion} max={100}/>}
            <small>{candidate.viaCount} vias · {candidate.traceLength} mm</small>
          </button>)}
        <details><summary>How layouts rank</summary>
          Error-free first, then higher routing, fewer errors, fewer vias, shorter traces and ID.
          Ranking, routing, vias and length reflect the original input. Errors update live.
        </details>
      </section>
      <div className="board">
        <Viewer key={layout.id} board={board} layout={layout} selected={part} select={select} change={update}
          anchors={anchors} bend={(trace, corner, x, y) =>
            update(layout.components, false, moveCorner(board, anchors, trace, corner, x, y))}/>
        <div className="tools">
          <b>Drawn paths · {drawn} mm</b>
          <span role="status">{status}</span>
        </div>
        <small>Drag parts or the dots at wire bends. Toggle Corners to hide the dots. Optimize favors fewer overlaps, then shorter paths.
          Edits apply to this preview and SVG. The JSON stays unchanged.</small>
      </div>
      <section className="panel inspector">
        <h3>Inspector</h3>
        <select aria-label="Select component" value={id} onChange={e => select(e.target.value)}>
          <option value="">Board overview</option>
          {layout.components.map(p => <option key={p.id} value={p.id}>{p.id} · {p.type}{p.critical && " · Critical"}</option>)}
        </select>
        {part ? <>
          <h2>{part.id}</h2>
          <p>{part.type}</p>
          <dl>
            <dt>X / Y</dt><dd>{part.x} / {part.y} mm</dd>
            <dt>Size</dt><dd>{part.width} × {part.height} mm</dd>
            {part.side && <><dt>Board side</dt><dd>{part.side}</dd></>}
            <dt>Rotation</dt><dd>{part.rotation}°</dd>
          </dl>
        </> : <p>Pick a component on the board or from the list to see its dimensions and position.</p>}
        {board.ground && critical.length > 0 && <>
          <h3>Critical grounding · {critical.length - missing.length}/{critical.length}</h3>
          <p>Select a part to trace {board.ground.layer} GND to {board.ground.reference}.</p>
          <div className="ground-list">
            {critical.map(p => <button key={p.id} aria-pressed={part === p} onClick={() => select(p.id)}
              className={p.groundNode == null ? "bad" : "ok"}>
              {p.id} {p.groundNode == null ? "· Missing GND" : "✓"}
            </button>)}
          </div>
          <small>Checks declared pads and shared GND points only. Vias and copper pours are omitted.</small>
        </>}
        <h3>Design checks · {count}</h3>
        {!count && <p className="ok">✓ No overlaps or reported issues</p>}
        {missing.map(p => <p className="bad" key={p.id}>
          <button onClick={() => select(p.id)}>{p.id}</button> has no {board.ground?.layer} GND path to {board.ground?.reference}.
        </p>)}
        {layout.overlaps.slice(0, 200).map(([a, b], i) => <p key={i} className="bad">
          <button onClick={() => select(a)}>{a}</button> overlaps <button onClick={() => select(b)}>{b}</button>
        </p>)}
        {layout.overlaps.length > 200 && <p>Showing the first 200 overlaps.</p>}
        {layout.violations.map((issue, i) => <p key={i}>
          <b className={issue.severity === "error" ? "bad" : "warning"}>{issue.severity} · {issue.type}</b>
          <br/>{issue.message}
        </p>)}
        <h3>{part ? `What ${part.id} does` : "How this board works"}</h3>
        <p aria-live="polite">{explain(board, layout, sample, part)}</p>
      </section>
    </div>
  </>;
}
