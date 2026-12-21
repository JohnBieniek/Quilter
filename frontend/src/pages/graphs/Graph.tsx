import { useId, useState } from "react";
import type { Design, Pad, Wire } from "../demo/model";
import Browser from "./Browser";
import Viewport from "./Viewport";
import { constrain, fit, groupBy, maxZoom, zoomAt } from "./navigation";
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
  const [camera, setCamera] = useState(() => fit(board));
  const [side, setSide] = useState("both");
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
  const dense = components.length > 30 || pads.length > 100;
  const detail = dense ? unit * Math.min(1.5, Math.sqrt(camera.zoom)) / camera.zoom : unit;
  const shown = components.filter(p => side === "both" || (p.side ?? "top") === side);
  const visible = new Set(shown.map(p => p.id));
  const current = parts.get(component);
  if (current && visible.has(current.id)) {
    shown.splice(shown.indexOf(current), 1);
    shown.push(current);
  }
  function focusPart(id: string) {
    const part = parts.get(id)!;
    inspect(id);
    if (side !== "both" && side !== (part.side ?? "top")) setSide(part.side ?? "top");
    const {cx, cy, w, h} = footprint(part);
    const zoom = Math.max(1, Math.min(maxZoom, board.width / (w*2.5), board.height / (h*1.6)));
    setCamera(constrain(board, {x: cx, y: cy, zoom}));
  }
  function zoom(factor: number) {
    if (current && camera.zoom === 1 && factor > 1) {
      const { cx, cy } = footprint(current);
      setCamera(constrain(board, { x: cx, y: cy, zoom: factor }));
    } else setCamera(view => zoomAt(board, view, factor));
  }
  return <section className="graph">
    <header>
      <h2>{board.name}</h2>
      <small>{components.length} components · {nets.length} nets</small>
      {candidates.length > 1 && <select aria-label="Graph layout" value={index}
        onChange={e => { setIndex(Number(e.target.value)); inspect(""); setSide("both"); setCamera(fit(board)); }}>
        {candidates.map((c, i) => <option value={i} key={c.id}>Layout {c.id}</option>)}
      </select>}
      <a download={dense ? "layout.graph.json" : "schematic.json"} href={"data:application/json;charset=utf-8," + encodeURIComponent(source)}>
        Download JSON
      </a>
    </header>
    {issues.length > 0 && <div className="graph-issues">
      <strong>Design checks · Errors {layout.errors} · Warnings {warnings}</strong>
      {[...groupBy(issues, issue => issue.severity + "/" + issue.message)].map(([key, group]) =>
        <details key={key} open={issues.length <= 5}>
          <summary className={group[0].severity === "error" ? "bad" : "warning"}>
            {group[0].message} · {group.length}
          </summary>
          {group.map((issue, i) => issue.owner && <button key={i} onClick={() => focusPart(issue.owner!)}>
            {issue.owner} · {issue.pin}
          </button>)}
        </details>)}
    </div>}
    <div className="graph-body">
      <Browser key={layout.id} layout={layout} selected={selected} failed={failed}
        component={component} focusPart={focusPart} select={select}/>
      <div className="graph-canvas">
        <div className="tools">
          <button aria-label="Zoom out" disabled={camera.zoom <= 1} onClick={() => zoom(.5)}>−</button>
          <strong>{Number(camera.zoom.toFixed(1))}×</strong>
          <button aria-label="Zoom in" disabled={camera.zoom >= maxZoom} onClick={() => zoom(2)}>+</button>
          <button onClick={() => setCamera(fit(board))}>Fit</button>
          <button disabled={!current} onClick={() => focusPart(component)}>Focus</button>
          {components.some(p => p.side) && <select aria-label="Board side" value={side}
            onChange={e => { setSide(e.target.value); inspect(""); }}>
            <option value="both">Both sides</option><option value="top">Top</option><option value="bottom">Bottom</option>
          </select>}
          <button aria-pressed={!selected} onClick={() => select("")}>All nets</button>
          {nets.length <= 12 && nets.map(({name: net}) => <button key={net} aria-pressed={selected === net}
            onClick={() => select(selected === net ? "" : net)}>
            <i style={{ background: color(net) }}/>{net}
          </button>)}
          {nets.length > 12 && selected && <b>{selected}</b>}
        </div>
        <Viewport board={board} camera={camera} setCamera={setCamera} unit={detail}>
          <defs>
            <pattern id={pattern} width={20*detail} height={20*detail} patternUnits="userSpaceOnUse">
              <circle cx={detail} cy={detail} r={detail} fill="#d9e4eb"/>
            </pattern>
          </defs>
          <rect width={board.width} height={board.height} fill={`url(#${pattern})`}/>
          {traces.map(({net, points, layer}, i) => (side === "both" || layer === side) &&
            <polyline key={i} points={points.join(" ")} fill="none" stroke={color(net)}
              strokeLinejoin="round" strokeWidth={(net === selected ? 5 : dense ? 1.5 : 3)*detail}
              opacity={!selected || selected === net ? 1 : .13} onClick={() => select(net)}>
              <title>{net}</title>
            </polyline>)}
          {shown.map(part => {
            const {w, h, cx, cy} = footprint(part);
            const invalid = failed.has(part.id);
            const current = component === part.id;
            const labelSize = Math.min(22*detail, h*.4, w*1.2/part.id.length);
            const badge = Math.min(18*detail, h*.36, w*.36);
            return <g key={part.id} role="button" tabIndex={0} aria-pressed={current}
              aria-label={part.id + (invalid ? " · Pin errors" : " · Inspect pins")}
              onClick={() => inspect(part.id)} onKeyDown={e => {
                if (e.key === "Enter" || e.key === " ") { e.preventDefault(); inspect(part.id); }
              }}>
              <rect x={part.x} y={part.y} width={w} height={h} rx={Math.min(10*detail,h/6,w/6)}
                fill={invalid ? "#fff0ef" : current ? "#d9f6ee" : "#f0f5f8"}
                fillOpacity={dense && !current ? .83 : 1}
                stroke={invalid ? "#b51d39" : current ? "#007560" : "#526b80"} strokeWidth={(current ? 5 : dense ? 1.4 : 2)*detail}/>
              {invalid && <text x={part.x+w-badge*.6} y={part.y+badge} fill="#ad1435"
                fontSize={badge} fontWeight="800" textAnchor="middle">!</text>}
              <title>{part.id + " · " + part.type}</title>
              {labelSize >= 8*detail && <text x={cx} y={cy} textAnchor="middle" dominantBaseline="central" fill="#152f44"
                fontWeight="700" fontSize={labelSize}>{part.id}</text>}
            </g>;
          })}
          {side === "both" && nets.map(({name: net, markers}) =>
            <g key={net} fill={color(net)} fontWeight="600" opacity={!selected || selected === net ? 1 : .18}>
              {markers.map((marker, j) => {
                const [x, y] = marker.point;
                if (marker.kind === "junction")
                  return <circle key={j} cx={x} cy={y} r={4*detail}/>;
                if (marker.kind === "port") {
                  return <g key={j} transform={`translate(${x} ${y}) scale(${detail})`}>
                    <path d="M-19 -9 H10 L20 0 10 9 H-19Z"/>
                    <text y="-17" textAnchor="middle" fontSize="16">{net}</text>
                  </g>;
                }
                return null;
              })}
            </g>)}
          {pads.map((pin, i) => {
            if (!visible.has(pin.owner)) return null;
            const part = parts.get(pin.owner)!;
            const [x, y] = pin.point;
            const { h } = footprint(part);
            const bottom = Math.abs(y - part.y - h) < .0001;
            const left = bottom || y === part.y || x === part.x;
            const invalid = pin.errors.length > 0;
            const connected = pin.wires.some(index => wires[index].net === selected);
            const label = pin.power || pin.net === "GND" ? pin.net : pin.id;
            const showLabel = !dense || (pin.owner === component && camera.zoom >= (pins.length > 12 ? 16 : 6));
            if (dense && !invalid && !connected && pin.owner !== component && camera.zoom < 3) return null;
            return <g key={i} className="pin" onClick={() => inspect(pin.owner)}
              fill={invalid ? "#b51d39" : color(pin.net ?? pin.id)} fontWeight="600"
              opacity={invalid || !selected || connected ? 1 : .22}>
              <title>{[pin.owner, pin.id, ...pin.errors].join(" · ")}</title>
              <circle cx={x} cy={y} r={(invalid ? 10 : dense ? 4 : 6)*detail} stroke="white" strokeWidth={detail}/>
              {invalid && <text x={x} y={y} fill="white" dominantBaseline="central" textAnchor="middle">!</text>}
              {showLabel && <text x={x+(left ? -12 : 12)*detail} y={y+(bottom ? 22 : -12)*detail}
                textAnchor={left ? "end" : "start"}>{dense ? pin.id : label}</text>}
            </g>;
          })}
        </Viewport>
        <footer role="status">{active ? [active.name, ...active.contacts.map(pair => pair.join(" · "))].join(" / ") :
          "Scroll over the graph to zoom. Drag to pan. Choose a component from the list to focus."}</footer>
      </div>
    </div>
    <div className="pin-header">
      {current && <><b>{current.id} · {current.type}</b>
        <button onClick={() => inspect("")}>Clear selection</button></>}
      {component && <strong role="status">{pins.length} pins · {pins.filter(p => p.errors.length).length} with errors</strong>}
      {!component && <small>{pads.filter(p => p.net).length} required pins · {failed.size} components with pin errors</small>}
    </div>
    {component && <PinTable key={component} pins={pins} wires={wires} select={select}/>}
  </section>;
}
