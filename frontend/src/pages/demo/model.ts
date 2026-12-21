export type Board = { name: string; width: number; height: number; units: "mm" };
export type Part = {
  id: string; type: string; x: number; y: number;
  width: number; height: number; rotation: number;
};
export type Candidate = {
  id: string; routingCompletion: number; viaCount: number; traceLength: number;
  components: Part[];
  traces: { net: string; layer: "top" | "bottom"; points: [number, number][] }[];
  violations: { type: string; severity: "error" | "warning"; message: string }[];
  overlaps: [string, string][];
  errors: number;
};
export type Design = { board: Board; candidates: Candidate[] };
