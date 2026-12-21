import CssBaseline from "@mui/material/CssBaseline";
import { useEffect, useState } from "react";
import Home from "./pages/home/Home";
import Demo from "./pages/demo/Demo";

export default function App() {
  const [demo, setDemo] = useState(location.hash === "#demo");
  useEffect(() => {
    const sync = () => setDemo(location.hash === "#demo");
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  return (
    <>
      <CssBaseline />
      <nav className="navigation">
        <strong>◈ Quilter</strong>
        <a href="#upload" aria-current={!demo ? "page" : undefined}>Validate JSON</a>
        <a href="#demo" aria-current={demo ? "page" : undefined}>Demo</a>
      </nav>
      <div hidden={demo}><Home /></div>
      <div hidden={!demo}><Demo active={demo} /></div>
    </>
  );
}
