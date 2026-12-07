import { render } from "preact";
import { App } from "./app/App";
import { ReceiptHandoff } from "./views/ReceiptHandoff";
import "./styles/tokens.css";
import "./styles/global.css";
import "./styles/shell.css";
import "./styles/views.css";

const root = document.getElementById("app");

if (!root) {
  throw new Error("Ion Community Client root element is missing");
}

render(<><App /><ReceiptHandoff /></>, root);
