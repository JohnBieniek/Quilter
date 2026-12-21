export type Board = { name: string; width: number; height: number; units: "mm";
  ground?: { layer: "top" | "bottom"; reference: string } };
export type Part = {
  id: string; type: string; x: number; y: number;
  critical?: boolean; groundNode?: number | null;
  width: number; height: number; rotation: number; side?: "top" | "bottom";
};
type Marker = { point: [number, number] } & (
  { kind: "pin"; owner: string; label: string } | { kind: "port" } | { kind: "junction" }
);
export type Pad = {
  owner: string; id: string; point: [number, number]; net: string | null;
  power?: "input" | "output"; wires: number[]; errors: string[];
};
export type Wire = { net: string; layer: string; terminals: [string | null, string][] };
export type Candidate = {
  graph?: {
    nets: { name: string; contacts: [string, string][]; markers: Marker[] }[];
    pads: Pad[];
    wires: Wire[];
    warnings: number;
    issues: { owner?: string; pin?: string; severity: "error" | "warning"; message: string }[];
  };
  id: string; routingCompletion: number | null; viaCount: number; traceLength: number;
  components: Part[];
  traces: { net: string; layer: "top" | "bottom"; points: [number, number][]; owners?: (string | null)[]; pins?: (string | null)[] }[];
  violations: { type: string; severity: "error" | "warning"; message: string }[];
  overlaps: [string, string][];
  groundTree?: [trace: number, point: number, parent: number | null][];
  errors: number;
};
export type Design = { board: Board; candidates: Candidate[] };
