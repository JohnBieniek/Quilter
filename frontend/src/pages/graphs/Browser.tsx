import { useState } from "react";
import type { Candidate } from "../demo/model";
import { browse } from "./navigation";

type Props = {
  layout: Candidate; failed: Set<string>; selected: string; component: string;
  focusPart: (id: string) => void; select: (net: string) => void;
};

export default function Browser({layout, failed, selected, component, focusPart, select}: Props) {
  const [showNets, setShowNets] = useState(false);
  const [query, setQuery] = useState("");
  const [grouped, setGrouped] = useState(true);
  const [alpha, setAlpha] = useState(false);
  const {sections, count} = browse(layout.components, layout.graph!, showNets, query, alpha, grouped);
  const label = showNets ? "nets" : "components";
  return <aside className="graph-browser">
    <div className="graph-tabs">
      {[false, true].map(nets => <button key={String(nets)} aria-pressed={showNets === nets}
        onClick={() => { setShowNets(nets); setQuery(""); }}>{nets ? "Nets" : "Components"}</button>)}
    </div>
    <input type="search" aria-label={"Search " + label} placeholder={"Search " + label}
      value={query} onChange={e => setQuery(e.target.value)}/>
    <div className="graph-sort">
      <select aria-label={"Sort " + label} value={alpha ? "alpha" : "input"}
        onChange={e => setAlpha(e.target.value === "alpha")}>
        <option value="input">Input order</option><option value="alpha">A–Z</option>
      </select>
      <label><input type="checkbox" checked={grouped} onChange={e => setGrouped(e.target.checked)}/> Group</label>
    </div>
    <small role="status">{count} {label}{grouped && !query.trim() ? " · By net family" : ""}</small>
    <div className="graph-results" key={label + query + grouped + alpha}>
      {!count && <p>No matching {label}.</p>}
      {sections.map(([group, rows]) => {
        const list = rows.map(({id, type}) => <button key={id} aria-pressed={id === (showNets ? selected : component)}
          onClick={() => showNets ? select(id === selected ? "" : id) : focusPart(id)}>
          <span>{id}{!showNets && failed.has(id) && <b className="bad"> · Error</b>}</span>
          <small>{type}</small>
        </button>);
        return !grouped || query.trim() ? <div key={group}>{list}</div> :
          <details key={group} open={count <= 12}>
            <summary>{group} · {rows.length}</summary>{list}
          </details>;
      })}
    </div>
  </aside>;
}
