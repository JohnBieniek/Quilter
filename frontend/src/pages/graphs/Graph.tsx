import { useId, useState } from "react";
import type { Design } from "../demo/model";
import { footprint } from "../demo/placement";
import "./graph.css";

function color(net: string) {
  return net === "PWR" ? "#b64b1d" : net === "GND" ? "#007560" : "#395ba5";
}

export default function Graph({ design, source }: { design: Design; source: string }) {
  const { board, candidates } = design;
  const [index, setIndex] = useState(0);
  const [selected, select] = useState("");
  const pattern = useId();
  const layout = candidates[index];
  const { components, traces } = layout;
  const nets = [...new Set(traces.map(t => t.net))];
  const parts = new Map(components.map(part => [part.id, part]));
  const unit = Math.min(board.width / 1360, board.height / 480);
  const junctions = new Map<string, number>();
  const key = (net: string, layer: string, point: number[]) => JSON.stringify([net, layer, ...point]);
  for (const trace of traces) {
    for (const point of trace.points) {
      const id = key(trace.net, trace.layer, point);
      junctions.set(id, (junctions.get(id) ?? 0) + 1);
    }
  }
  const contacts = new Set<string>();
  for (const trace of traces) {
    if (trace.net !== selected) continue;
    trace.owners?.forEach((owner, i) => {
      if (owner) contacts.add(owner + " · " + (trace.pins?.[i] ?? trace.net));
    });
  }

  return <section className="graph">
    <header>
      <h2>{board.name}</h2>
      <small>{components.length} components · {nets.length} nets</small>
      {candidates.length > 1 && <select aria-label="Graph layout" value={index}
        onChange={e => { setIndex(Number(e.target.value)); select(""); }}>
        {candidates.map((c, i) => <option value={i} key={c.id}>Layout {c.id}</option>)}
      </select>}
      <a download="schematic.json" href={"data:application/json;charset=utf-8," + encodeURIComponent(source)}>
        Download JSON
      </a>
    </header>
    <div className="tools">
      <button aria-pressed={!selected} onClick={() => select("")}>All nets</button>
      {nets.map(net => <button key={net} aria-pressed={selected === net}
        onClick={() => select(selected === net ? "" : net)}>
        <i style={{ background: color(net) }}/>{net}
      </button>)}
    </div>
    <div className="graph-scroll">
      <svg viewBox={`0 0 ${board.width} ${board.height}`} role="img"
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
          return <g key={part.id}>
            <rect x={part.x} y={part.y} width={w} height={h} rx={Math.min(10*unit,h/6)}
              fill="#f0f5f8" stroke="#526b80" strokeWidth={2*unit}/>
            <text x={cx} y={cy} textAnchor="middle" dominantBaseline="central" fill="#152f44"
              fontWeight="700" fontSize={Math.min(22*unit, h*.4, w*1.2/part.id.length)}>{part.id}</text>
          </g>;
        })}
        {traces.map(({net, layer, points, owners, pins}, i) =>
          <g key={i} fill={color(net)} fontWeight="600" opacity={!selected || selected === net ? 1 : .18}>
            {points.map(([x,y], j) => {
              const owner = owners?.[j];
              const part = owner && parts.get(owner);
              if (!part) {
                if (junctions.get(key(net, layer, [x,y]))! > 1)
                  return <circle key={j} cx={x} cy={y} r={5*unit}/>;
                if (!owners || (j !== 0 && j !== points.length-1)) return null;
                return <g key={j} transform={`translate(${x} ${y}) scale(${unit})`}>
                  <path d="M-19 -9 H10 L20 0 10 9 H-19Z"/>
                  <text y="-17" textAnchor="middle" fontSize="16">{net}</text>
                </g>;
              }
              const { h } = footprint(part);
              const bottom = Math.abs(y - part.y - h) < .0001;
              const vertical = bottom || y === part.y;
              const left = vertical || x === part.x;
              return <g key={j}>
                <circle cx={x} cy={y} r={6*unit} stroke="white" strokeWidth={2*unit}/>
                <text x={x+(left ? -10 : 10)*unit} y={y+(bottom ? 22 : -10)*unit}
                  textAnchor={left ? "end" : "start"}>{pins?.[j] ?? net}</text>
              </g>;
            })}
          </g>)}
      </svg>
    </div>
    <footer role="status">{selected ? [selected, ...contacts].join("   /   ") :
      "Select a net to highlight its connections. Diagram positions are illustrative."}</footer>
  </section>;
}
