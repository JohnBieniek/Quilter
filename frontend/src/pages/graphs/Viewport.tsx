import { useEffect, useRef, type Dispatch, type ReactNode, type SetStateAction } from "react";
import type { Board } from "../demo/model";
import { constrain, zoomAt, type Camera } from "./navigation";

type Props = {
  board: Board; camera: Camera; setCamera: Dispatch<SetStateAction<Camera>>;
  unit: number; children: ReactNode;
};

export default function Viewport({board, camera, setCamera, unit, children}: Props) {
  const ref = useRef<SVGSVGElement>(null);
  const drag = useRef<{id: number; x: number; y: number; start: Camera; scale: number} | null>(null);
  const moved = useRef(false);
  useEffect(() => {
    const svg = ref.current!;
    function wheel(event: WheelEvent) {
      const matrix = svg.getScreenCTM();
      if (!matrix || !event.deltaY) return;
      event.preventDefault();
      const point = new DOMPoint(event.clientX, event.clientY).matrixTransform(matrix.inverse());
      const delta = event.deltaY * (event.deltaMode === 0 ? 1 : 16);
      const factor = Math.pow(2, Math.max(-1, Math.min(1, -delta / 350)));
      setCamera(current => zoomAt(board, current, factor, point));
    }
    svg.addEventListener("wheel", wheel, {passive: false});
    return () => svg.removeEventListener("wheel", wheel);
  }, [board, setCamera]);

  const w = board.width/camera.zoom, h = board.height/camera.zoom;
  return <svg ref={ref} viewBox={[camera.x-w/2, camera.y-h/2, w, h].join(" ")}
    role="group" aria-label={board.name + " schematic"} fontFamily="system-ui" fontSize={16*unit}
    className={camera.zoom > 1 ? "zoomed" : undefined}
    onPointerDown={e => {
      if (e.button || !e.isPrimary) return;
      moved.current = false;
      const scale = e.currentTarget.getScreenCTM()?.a;
      if (scale && camera.zoom > 1)
        drag.current = {id: e.pointerId, x: e.clientX, y: e.clientY, start: camera, scale};
    }}
    onPointerMove={e => {
      const down = drag.current;
      if (!down || down.id !== e.pointerId) return;
      const dx = down.x-e.clientX, dy = down.y-e.clientY;
      if (!moved.current && Math.hypot(dx, dy) < 4) return;
      if (!moved.current) e.currentTarget.setPointerCapture(e.pointerId);
      moved.current = true;
      setCamera(constrain(board, { x: down.start.x + dx/down.scale,
        y: down.start.y + dy/down.scale, zoom: down.start.zoom }));
    }}
    onPointerLeave={e => { if (!e.currentTarget.hasPointerCapture(e.pointerId)) drag.current = null; }}
    onPointerUp={() => { drag.current = null; }}
    onPointerCancel={() => { drag.current = null; }}
    onClickCapture={e => { if (moved.current && e.detail) e.stopPropagation(); }}>
    {children}
  </svg>;
}
