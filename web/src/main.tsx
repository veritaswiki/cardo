import { render } from "preact";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App.tsx";

const rootEl = document.getElementById("root");
if (!rootEl) {
  throw new Error("Missing #root mount container");
}

render(<App />, rootEl);
