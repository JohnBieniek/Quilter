import CssBaseline from "@mui/material/CssBaseline";
import { useEffect, useState } from "react";
import Home from "./pages/home/Home";
import Demo from "./pages/demo/Demo";

export default function App() {
  const [page, setPage] = useState(location.hash);
  const demo = page === "#demo";
  const graphs = page === "#graphs";
  const real = page === "#real";
  useEffect(() => {
    const sync = () => setPage(location.hash);
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  return (
    <>
      <CssBaseline />
      <nav className="navigation">
        <strong>◈ Quilter</strong>
        <a href="#upload" aria-current={!demo && !real && !graphs ? "page" : undefined}>Validate JSON</a>
        <a href="#demo" aria-current={demo ? "page" : undefined}>Demo</a>
        <a href="#real" aria-current={real ? "page" : undefined}>Real examples</a>
        <a href="#graphs" aria-current={graphs ? "page" : undefined}>Graphs</a>
      </nav>
      <div hidden={demo || real || graphs}><Home /></div>
      <div hidden={!demo}><Demo active={demo} /></div>
      <div hidden={!real}><Demo active={real} real /></div>
      <div hidden={!graphs}><Demo active={graphs} graphs /></div>
    </>
  );
}
