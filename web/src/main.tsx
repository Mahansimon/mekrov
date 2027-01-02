import {createRoot} from "react-dom/client";
import App from "./App";
import "./styles/tokens.css";
import "./styles/styles.css";
import "./styles/shell-motion.css";
import "./styles/connection-test.css";
createRoot(document.getElementById("root")!).render(<App/>);
