export type Board = { name: string; width: number; height: number; units: "mm";
  ground?: { layer: "top" | "bottom"; reference: string } };
export type Part = {
  id: string; type: string; x: number; y: number;
  critical?: boolean; groundNode?: number | null;
  width: number; height: number; rotation: number; side?: "top" | "bottom";
};
export type Candidate = {
  id: string; routingCompletion: number | null; viaCount: number; traceLength: number;
  components: Part[];
  traces: { net: string; layer: "top" | "bottom"; points: [number, number][]; owners?: (string | null)[]; pins?: (string | null)[] }[];
  violations: { type: string; severity: "error" | "warning"; message: string }[];
  overlaps: [string, string][];
  groundTree?: [trace: number, point: number, parent: number | null][];
  errors: number;
};
export type Design = { board: Board; candidates: Candidate[] };
