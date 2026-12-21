import { useId, useState } from "react";
import type { Design, Pad, Wire } from "../demo/model";
import { footprint } from "../demo/placement";
import "./graph.css";

function color(net: string) {
  return net === "PWR" ? "#b64b1d" : net === "GND" ? "#007560" : "#395ba5";
}

function Destinations({ wire, pin }: { wire: Wire; pin: Pad }) {
  const [expanded, setExpanded] = useState(false);
  const long = wire.terminals.length > 50;
  const list = long && !expanded ? wire.terminals.slice(0, 50) : wire.terminals;
  const peers = list.filter(([id, name]) => id !== pin.owner || name !== pin.id);
  return <div>
    {peers.map(([id, name]) => id ? id + " · " + name : name).join(", ") || "Open end"}
    {long && <button aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
      {expanded ? "Show fewer" : "Show all"}
    </button>}
  </div>;
}

function PinTable({ pins, wires, select }: {
  pins: Pad[]; wires: Wire[]; select: (net: string) => void;
}) {
  if (!pins.length) return <p>No pin definitions or owned trace points for this component.</p>;
  return <div className="graph-scroll"><table>
    <thead><tr><th>Pin</th><th>Expected</th><th>Trace</th><th>Connected to</th><th>Check</th></tr></thead>
    <tbody>{pins.map((pin, i) => {
      const connections = pin.wires.map(index => wires[index]);
      return <tr key={i} className={pin.errors.length ? "pin-error" : undefined}>
        <th scope="row">{pin.id}</th>
        <td>{pin.net ?? "Undeclared"} {pin.power}</td>
        <td>{connections.length ? connections.map((wire, j) =>
          <button key={j} onClick={() => select(wire.net)}>{wire.net} · {wire.layer}</button>) : "None"}</td>
        <td>{connections.length ? connections.map((wire, j) =>
          <Destinations key={j} wire={wire} pin={pin}/>) : "—"}</td>
        <td>{pin.errors.length ? <strong className="bad">{pin.errors.join(" ")}</strong> :
          pin.net ? <span className="ok">✓ Connected</span> : "Unchecked"}</td>
      </tr>;
    })}</tbody>
  </table></div>;
}

export default function Graph({ design, source }: { design: Design; source: string }) {
  const { board, candidates } = design;
  const [index, setIndex] = useState(0);
  const [selected, select] = useState("");
  const [component, setComponent] = useState("");
  function inspect(id: string) {
    setComponent(id);
    select("");
  }
  const pattern = useId();
  const layout = candidates[index];
  const { components, traces } = layout;
  if (!layout.graph) return <p role="alert">The server did not return a graph review.</p>;
  const { nets, issues, warnings, pads, wires } = layout.graph;
  const pins = pads.filter(pin => pin.owner === component);
  const failed = new Set(pads.filter(pin => pin.errors.length).map(pin => pin.owner));
  const active = nets.find(net => net.name === selected);
  const parts = new Map(components.map(part => [part.id, part]));
  const unit = Math.min(board.width / 1360, board.height / 480);
  return <section className="graph">
    <header>
      <h2>{board.name}</h2>
      <small>{components.length} components · {nets.length} nets</small>
      {candidates.length > 1 && <select aria-label="Graph layout" value={index}
        onChange={e => { setIndex(Number(e.target.value)); inspect(""); }}>
        {candidates.map((c, i) => <option value={i} key={c.id}>Layout {c.id}</option>)}
      </select>}
      <a download="schematic.json" href={"data:application/json;charset=utf-8," + encodeURIComponent(source)}>
        Download JSON
      </a>
    </header>
    {issues.length > 0 && <details className="graph-issues" open>
      <summary>Design checks · Errors {layout.errors} · Warnings {warnings}</summary>
      {issues.map((issue, i) => <p key={i} className={issue.severity === "error" ? "bad" : "warning"}>
        {issue.owner && <button onClick={() => inspect(issue.owner!)}>{issue.owner} · {issue.pin}</button>} {issue.message}
      </p>)}
    </details>}
    <div className="tools">
      <button aria-pressed={!selected} onClick={() => select("")}>All nets</button>
      {nets.map(({name: net}) => <button key={net} aria-pressed={selected === net}
        onClick={() => select(selected === net ? "" : net)}>
        <i style={{ background: color(net) }}/>{net}
      </button>)}
    </div>
    <div className="graph-scroll">
      <svg viewBox={`0 0 ${board.width} ${board.height}`} role="group"
        aria-label={board.name + " schematic"} fontFamily="system-ui" fontSize={16*unit}>
        <defs>
          <pattern id={pattern} width={20*unit} height={20*unit} patternUnits="userSpaceOnUse">
            <circle cx={unit} cy={unit} r={unit} fill="#d9e4eb"/>
          </pattern>
        </defs>
        <rect width={board.width} height={board.height} fill={`url(#${pattern})`}/>
        {traces.map(({net, points}, i) =>
          <polyline key={i} points={points.join(" ")} fill="none" stroke={color(net)}
            strokeLinejoin="round" strokeWidth={(net === selected ? 5 : 3)*unit}
            opacity={!selected || selected === net ? 1 : .13} onClick={() => select(net)}>
            <title>{net}</title>
          </polyline>)}
        {components.map(part => {
          const {w, h, cx, cy} = footprint(part);
          const invalid = failed.has(part.id);
          const current = component === part.id;
          return <g key={part.id} role="button" tabIndex={0} aria-pressed={current}
            aria-label={part.id + (invalid ? " · Pin errors" : " · Inspect pins")}
            onClick={() => inspect(part.id)} onKeyDown={e => {
              if (e.key === "Enter" || e.key === " ") { e.preventDefault(); inspect(part.id); }
            }}>
            <rect x={part.x} y={part.y} width={w} height={h} rx={Math.min(10*unit,h/6)}
              fill={invalid ? "#fff0ef" : current ? "#d9f6ee" : "#f0f5f8"}
              stroke={invalid ? "#b51d39" : current ? "#007560" : "#526b80"} strokeWidth={(current ? 5 : 2)*unit}/>
            {invalid && <text x={part.x+w-15*unit} y={part.y+22*unit} fill="#ad1435"
              fontSize={20*unit} fontWeight="800" textAnchor="middle">!</text>}
            <text x={cx} y={cy} textAnchor="middle" dominantBaseline="central" fill="#152f44"
              fontWeight="700" fontSize={Math.min(22*unit, h*.4, w*1.2/part.id.length)}>{part.id}</text>
          </g>;
        })}
        {nets.map(({name: net, markers}) =>
          <g key={net} fill={color(net)} fontWeight="600" opacity={!selected || selected === net ? 1 : .18}>
            {markers.map((marker, j) => {
              const [x, y] = marker.point;
              if (marker.kind === "junction")
                return <circle key={j} cx={x} cy={y} r={5*unit}/>;
              if (marker.kind === "port") {
                return <g key={j} transform={`translate(${x} ${y}) scale(${unit})`}>
                  <path d="M-19 -9 H10 L20 0 10 9 H-19Z"/>
                  <text y="-17" textAnchor="middle" fontSize="16">{net}</text>
                </g>;
              }
              return null;
            })}
          </g>)}
        {pads.map((pin, i) => {
          const part = parts.get(pin.owner)!;
          const [x, y] = pin.point;
          const { h } = footprint(part);
          const bottom = Math.abs(y - part.y - h) < .0001;
          const left = bottom || y === part.y || x === part.x;
          const invalid = pin.errors.length > 0;
          const connected = pin.wires.some(index => wires[index].net === selected);
          const label = pin.power || pin.net === "GND" ? pin.net : pin.id;
          return <g key={i} className="pin" onClick={() => inspect(pin.owner)}
            fill={invalid ? "#b51d39" : color(pin.net ?? pin.id)} fontWeight="600"
            opacity={invalid || !selected || connected ? 1 : .22}>
            <title>{[pin.owner, pin.id, ...pin.errors].join(" · ")}</title>
            <circle cx={x} cy={y} r={(invalid ? 10 : 6)*unit} stroke="white" strokeWidth={2*unit}/>
            {invalid && <text x={x} y={y} fill="white" dominantBaseline="central" textAnchor="middle">!</text>}
            <text x={x+(left ? -12 : 12)*unit} y={y+(bottom ? 22 : -12)*unit}
              textAnchor={left ? "end" : "start"}>{label}</text>
          </g>;
        })}
      </svg>
    </div>
    <footer role="status">{active ? [active.name, ...active.contacts.map(pair => pair.join(" · "))].join("   /   ") :
      "Select a component to inspect its pins or a net to highlight its traces."}</footer>
    <div className="pin-header">
      <select aria-label="Inspect component pins" value={component} onChange={e => inspect(e.target.value)}>
        <option value="">Inspect a component</option>
        {components.map(p => <option key={p.id} value={p.id}>{p.id}{failed.has(p.id) && " · Pin errors"}</option>)}
      </select>
      {component && <strong role="status">{pins.length} pins · {pins.filter(p => p.errors.length).length} with errors</strong>}
      {!component && <small>{pads.filter(p => p.net).length} required pins · {failed.size} components with pin errors</small>}
    </div>
    {component && <PinTable pins={pins} wires={wires} select={select}/>}
  </section>;
}
