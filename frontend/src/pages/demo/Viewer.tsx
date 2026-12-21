import { type PointerEvent, useId, useRef, useState } from "react";
import type { Board, Candidate, Part } from "./model";
import { type connections, editable, footprint, groundPath, move } from "./placement";

type Corner = { trace: number; index: number; x: number; y: number };

type Props = {
  anchors: ReturnType<typeof connections>;
  bend: (trace: number, index: number, x: number, y: number) => void;
  change: (parts: Part[]) => void;
  board: Board; layout: Candidate; selected?: Part; select: (id: string) => void;
};

export default function Viewer({ board, layout, selected, select, change, anchors, bend }: Props) {
  const { width, height } = board;
  const uid = useId();
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ pointer: number; x: number; y: number; part?: Part; corner?: Corner } | null>(null);
  const [zoom, setZoom] = useState(1);
  const [center, setCenter] = useState({ x: width / 2, y: height / 2 });
  const [layers, setLayers] = useState({ top: true, bottom: true, labels: true, grid: true, corners: true });
  const [cursor, setCursor] = useState("");
  const unit = Math.min(width, height) / 60;
  const handleSize = layout.traces.length > 50 ? unit * .45 : unit;
  const visible = layout.components.filter(p => !p.side || layers[p.side]);
  const parts = selected && visible.includes(selected)
    ? [...visible.filter(p => p !== selected), selected] : visible;
  const path = groundPath(layout, selected);
  const showPath = path.length > 0 && board.ground && layers[board.ground.layer];
  const conflicts = new Set(layout.overlaps.flat());
  const vw = width * 1.12 / zoom;
  const vh = height * 1.12 / zoom;
  const view = [center.x - vw / 2, center.y - vh / 2, vw, vh].join(" ");

  const [hover, setHover] = useState<Corner>();

  function nearbyCorner(event: PointerEvent<SVGSVGElement>): Corner | undefined {
    if (!layers.corners || (event.target as Element).closest("[data-part]")) return;
    const matrix = event.currentTarget.getScreenCTM();
    if (!matrix) return;
    const point = new DOMPoint(event.clientX, event.clientY).matrixTransform(matrix.inverse());
    // Use screen pixels so even a small board has comfortable targets.
    const radius = Math.max(event.pointerType === "touch" ? 18 : 12,
      handleSize * 1.2 * matrix.a / Math.sqrt(zoom));
    let closest = radius * radius;
    let corner: Corner | undefined;
    layout.traces.forEach((path, trace) => {
      if (!layers[path.layer]) return;
      path.points.forEach(([x, y], index) => {
        if (!editable(anchors[trace], index)) return;
        const distance = ((x - point.x) * matrix.a) ** 2 + ((y - point.y) * matrix.d) ** 2;
        if (distance <= closest) {
          closest = distance;
          corner = { trace, index, x, y };
        }
      });
    });
    return corner;
  }

  function scale(next: number) {
    setZoom(next);
    if (next === 1) setCenter({ x: width / 2, y: height / 2 });
    else if (selected) {
      const { cx, cy } = footprint(selected);
      setCenter({ x: cx, y: cy });
    }
  }

  function download() {
    const copy = svg.current!.cloneNode(true) as SVGSVGElement;
    copy.setAttribute("viewBox", `0 0 ${width} ${height}`);
    copy.setAttribute("width", `${width}mm`);
    copy.setAttribute("height", `${height}mm`);
    copy.querySelectorAll("[data-corner]").forEach(element => element.remove());
    copy.querySelectorAll("[tabindex]").forEach(element => element.removeAttribute("tabindex"));
    const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)],
      { type: "image/svg+xml" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "quilter-board.svg";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return <section className="viewer">
    <div className="tools">
      {(["top", "bottom", "labels", "grid", "corners"] as const).map(key =>
        <button key={key} aria-pressed={layers[key]} onClick={() =>
          setLayers({ ...layers, [key]: !layers[key] })}>
          <i className={key} />{key}
        </button>)}
      <button className="export" onClick={download}>↓ SVG</button>
    </div>
    {layout.groundTree && <div className="ground-key">
      <span>◆ Critical</span><span>✓ Grounded</span><span>! Missing GND</span>
      {selected?.critical && <strong role="status">{selected.id} {path.length
        ? showPath ? `→ ${board.ground?.layer} GND → ${board.ground?.reference}`
          : `· Enable ${board.ground?.layer} to see the GND path`
        : "· No ground path"}</strong>}
    </div>}
    <svg ref={svg} viewBox={view} aria-label={board.name + " layout " + layout.id}
      onPointerDown={event => {
        if (event.button || drag.current) return;
        const corner = nearbyCorner(event);
        setHover(corner);
        const target = (event.target as Element).closest("[data-part]");
        const part = layout.components.find(p => p.id === target?.getAttribute("data-part"));
        if (part) select(part.id);
        event.currentTarget.setPointerCapture(event.pointerId);
        drag.current = { pointer: event.pointerId, x: event.clientX, y: event.clientY, part, corner };
      }}
      onLostPointerCapture={event => {
        if (drag.current?.pointer === event.pointerId) drag.current = null;
      }}
      onPointerLeave={() => { setCursor(""); setHover(undefined); }}
      onPointerMove={event => {
        const matrix = event.currentTarget.getScreenCTM();
        if (!matrix) return;
        const { clientX: x, clientY: y } = event;
        const point = new DOMPoint(x, y).matrixTransform(matrix.inverse());
        setCursor(point.x >= 0 && point.x <= width && point.y >= 0 && point.y <= height
          ? `${point.x.toFixed(2)}, ${point.y.toFixed(2)} mm` : "");
        const start = drag.current;
        if (!start) {
          setHover(nearbyCorner(event));
          return;
        }
        if (start.pointer !== event.pointerId) return;
        const dx = (start.x - x) / matrix.a;
        const dy = (start.y - y) / matrix.d;
        if (start.corner) {
          const c = start.corner;
          bend(c.trace, c.index, c.x - dx, c.y - dy);
        } else if (start.part) {
          const part = start.part;
          const next = move(board, part, part.x - dx, part.y - dy);
          change(layout.components.map(p => p.id === part.id ? next : p));
        } else if (zoom > 1) {
          setCenter(c => ({ x: Math.max(0, Math.min(width, c.x + dx)),
            y: Math.max(0, Math.min(height, c.y + dy)) }));
          drag.current = { ...start, x, y };
        }
      }}>
      <defs>
        <pattern id={uid + "dots"} width={unit*3} height={unit*3} patternUnits="userSpaceOnUse">
          <circle cx={unit} cy={unit} r={unit*.13} fill="#b8f6d3" opacity=".35"/>
        </pattern>
        <linearGradient id={uid + "mask"} x2=".8" y2="1">
          <stop stopColor="#147361"/><stop offset="1" stopColor="#074138"/>
        </linearGradient>
      </defs>
      <rect width={width} height={height} fill={`url(#${uid}mask)`} stroke="#8ad5ac" strokeWidth={unit*.4}/>
      {layers.grid && <rect width={width} height={height} fill={`url(#${uid}dots)`}/>}
      {(["bottom", "top"] as const).map(layer => layers[layer] &&
        <g key={layer} fill="none" stroke={layer === "top" ? "#ffbf62" : "#69caff"}
          strokeWidth={layout.components[0]?.side ? Math.min(unit*.45, .32) : unit*.58} strokeLinejoin="round" strokeLinecap="round">
          {layout.traces.map((trace, i) => trace.layer === layer &&
            <polyline key={i} points={trace.points.map(p => p.join(",")).join(" ")}>
              <title>{trace.net} · {layer}</title>
            </polyline>)}
        </g>)}
      {parts.map(part => {
        const { w, h, cx, cy } = footprint(part);
        const size = Math.min(w, h);
        const color = selected === part ? "#fcff81" : conflicts.has(part.id) ? "#ff7979" : part.side === "bottom" ? "#91ccff" : "#c4ded2";
        const state = part.critical ? ` · Critical · ${part.groundNode == null ? "Missing GND" : "Grounded"}` : "";
        const badge = Math.min(size * .23, unit * 2);
        return <g key={part.id} data-part={part.id} role="button" tabIndex={0} aria-label={part.id + " " + part.type + state}
          aria-pressed={selected === part} onClick={() => select(part.id)}
          onKeyDown={e => {
            if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(part.id); }
          }}>
          <title>{part.id} · {part.type}{state} · {part.x}, {part.y} mm</title>
          <rect x={part.x} y={part.y} width={w} height={h} rx={size*.08}
            fill={selected === part ? "#47492a" : part.side === "bottom" ? "#102f4c" : "#101d25"} fillOpacity={part.side && selected !== part ? .83 : 1} stroke={color} strokeWidth={size*.05}/>
          <g transform={`translate(${cx} ${cy}) rotate(${part.rotation})`}>
            {["mcu", "driver", "regulator"].includes(part.type.toLowerCase()) &&
              [-1, 1].map(side => <path key={side}
                d={`M ${side * part.width*.44} ${-part.height*.3} v ${part.height*.65}`}
                stroke="#e7bf78" strokeWidth={size*.09} strokeDasharray={part.height*.06}/>)}
            <circle cx={-part.width*.38} cy={-part.height*.36} r={size*.05} fill={color}/>
          </g>
          {layers.labels && <text x={cx} y={cy} textAnchor="middle" dominantBaseline="central"
            fontFamily="monospace" fill={color} fontWeight="bold"
            fontSize={Math.min(h*.45, w*1.25/part.id.length, unit*3)}>{part.id}</text>}
          {part.critical && <g transform={`translate(${part.x+w-badge*.3} ${part.y+badge*.3}) scale(${badge})`}>
            <path d="M0 -1.2 L1.2 0 0 1.2 -1.2 0Z" fill={part.groundNode == null ? "#ff8585" : "#63ffcd"}
              stroke="#071820" strokeWidth=".15"/>
            <path d={part.groundNode == null ? "M0 -.5 V.12 M0 .42 V.55" : "M-.5 0 L-.14 .38 .5 -.38"}
              fill="none" stroke="#071820" strokeWidth=".23" strokeLinecap="round"/>
          </g>}
        </g>;
      })}
      {showPath && <g pointerEvents="none" fill="none" strokeLinejoin="round" strokeLinecap="round">
        <polyline points={path.join(" ")} stroke="#052924" strokeWidth={unit*1.65}/>
        <polyline points={path.join(" ")} stroke="#63ffcd" strokeWidth={unit*.9}/>
        {[path[0], path[path.length-1]].map(([x,y], i) =>
          <circle key={i} cx={x} cy={y} r={unit*1.1} fill={i ? "#63ffcd" : "#fcff81"}
            stroke="#052924" strokeWidth={unit*.4}/>)}
      </g>}
      {layers.corners && layout.traces.map((trace, i) => layers[trace.layer] &&
        trace.points.map(([x, y], j) => editable(anchors[i], j) &&
          <circle key={i + "-" + j} data-corner={j}
            className={hover?.trace === i && hover.index === j ? "near" : undefined} cx={x} cy={y}
            r={handleSize / Math.sqrt(zoom)} fill="#091520"
            stroke={trace.layer === "top" ? "#ffbf62" : "#69caff"}
            strokeWidth={handleSize * .36 / Math.sqrt(zoom)}>
            <title>Drag {trace.net} bend · {trace.layer}</title>
          </circle>))}
    </svg>
    <div className="tools">
      <button aria-label="Zoom out" disabled={zoom === 1} onClick={() => scale(zoom / 2)}>−</button>
      <span>{zoom}×</span>
      <button aria-label="Zoom in" disabled={zoom === 8} onClick={() => scale(zoom * 2)}>+</button>
      <button onClick={() => scale(1)}>Fit</button>
      <small>{cursor || (zoom > 1 ? "Drag to pan" : "Drag a part to move it")}</small>
    </div>
  </section>;
}
