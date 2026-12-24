import { invoke } from "@tauri-apps/api/core";
import { useEffect, useRef, useState } from "react";
import { Capture } from "./capture.ts";
import type { Update } from "./types.ts";

const POLL_MS = 250;

/** Asks the core for changes for as long as the window is open. `version`
 *  changes with the capture, since `capture` itself stays the same object. */
export function useCapture(onError: (message: string) => void) {
  const capture = useRef(new Capture()).current;
  const [update, setUpdate] = useState<Omit<Update, "changes">>();
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let timer: number | undefined;
    let ended = false;
    let all = true;
    let shown = "";
    const next = async () => {
      try {
        const { changes, ...rest } = await invoke<Update>("poll", { all });
        if (ended) return;
        all = false;
        // Drawing again for nothing would go through all rows each time.
        if (capture.apply(changes)) setVersion((v) => v + 1);
        const now = JSON.stringify(rest);
        // While capturing, the clock runs.
        if (now !== shown || rest.status.state === "running") setUpdate(rest);
        shown = now;
      } catch (e) {
        // Part of the capture may be missing now, so ask for all of it.
        all = true;
        onError(`The window could not read the capture: ${e}`);
      }
      if (!ended) timer = window.setTimeout(next, POLL_MS);
    };
    next();
    return () => {
      ended = true;
      clearTimeout(timer);
    };
  }, []);

  return { capture, update, version };
}
