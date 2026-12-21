import { useEffect, useRef, useState } from "react";
import motor from "./examples/motor.json?raw";
import sensor from "./examples/sensor.json?raw";
import power from "./examples/power.json?raw";
import type { Design } from "./model";
import Viewer from "./Viewer";
import "./demo.css";

const samples = { "Motor controller": motor, "Air sensor": sensor, "Power module": power };
const limit = 1024 * 1024;

export default function Demo({ active }: { active: boolean }) {
  const initialized = useRef(false);
  const file = useRef<HTMLInputElement>(null);
  const [source, setSource] = useState(motor);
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
      const response = await fetch("/api/demo", {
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
      void submit(motor);
    }
  }, [active]);

  return <main className="demo">
    <header>
      <h1>PCB layout review</h1>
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
      <small>Try a sample</small>
      {Object.entries(samples).map(([name, text]) =>
        <button key={name} disabled={busy} aria-pressed={source === text}
          onClick={() => submit(text)}>{name}</button>)}
    </div>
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
    {result && <Review design={result}/>}
  </main>;
}

function Review({ design: { board, candidates } }: { design: Design }) {
  const [index, setIndex] = useState(0);
  const [id, select] = useState("");
  const layout = candidates[index];
  const part = layout.components.find(p => p.id === id);
  const count = layout.violations.length + layout.overlaps.length;

  return <>
    <header>
      <h2>{board.name}</h2>
      <small>{board.width} × {board.height} mm</small>
      <small>{layout.components.length} parts</small>
      <small>{layout.traces.length} traces</small>
    </header>
    <div className="workspace">
      <section className="panel">
        <h3>Candidates · {candidates.length}</h3>
        {candidates.map((candidate, i) =>
          <button className="candidate" key={candidate.id} aria-pressed={index === i}
            onClick={() => { setIndex(i); select(""); }}>
            <b>Layout {candidate.id}</b>
            <span className={candidate.errors ? "bad" : "ok"}>
              {candidate.errors} {candidate.errors === 1 ? "error" : "errors"}
            </span>
            <div>{candidate.routingCompletion}% routed</div>
            <progress value={candidate.routingCompletion} max={100}/>
            <small>{candidate.viaCount} vias · {candidate.traceLength} mm</small>
          </button>)}
        <details><summary>How layouts rank</summary>
          Error-free first, then higher routing, fewer errors, fewer vias, shorter traces and ID.
          Routing, vias and length are supplied metrics.
        </details>
      </section>
      <Viewer key={layout.id} board={board} layout={layout} selected={part} select={select}/>
      <section className="panel inspector">
        <h3>Inspector</h3>
        <select aria-label="Select component" value={id} onChange={e => select(e.target.value)}>
          <option value="">Select a part</option>
          {layout.components.map(p => <option key={p.id} value={p.id}>{p.id} · {p.type}</option>)}
        </select>
        {part ? <>
          <h2>{part.id}</h2>
          <p>{part.type}</p>
          <dl>
            <dt>X / Y</dt><dd>{part.x} / {part.y} mm</dd>
            <dt>Size</dt><dd>{part.width} × {part.height} mm</dd>
            <dt>Rotation</dt><dd>{part.rotation}°</dd>
          </dl>
        </> : <p>Pick a component on the board or from the list to see its dimensions and position.</p>}
        <h3>Design checks · {count}</h3>
        {!count && <p className="ok">✓ No overlaps or reported issues</p>}
        {layout.overlaps.map(([a, b], i) => <p key={i} className="bad">
          <button onClick={() => select(a)}>{a}</button> overlaps <button onClick={() => select(b)}>{b}</button>
        </p>)}
        {layout.violations.map((issue, i) => <p key={i}>
          <b className={issue.severity === "error" ? "bad" : "warning"}>{issue.severity} · {issue.type}</b>
          <br/>{issue.message}
        </p>)}
      </section>
    </div>
  </>;
}
