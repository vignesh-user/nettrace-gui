// What the tables, the tree and the details show about a process.
import { useState } from "react";
import { Program } from "./icons.tsx";
import type { Capture } from "../capture/capture.ts";
import type { Process } from "../capture/types.ts";
import { serviceNames } from "../lib/format.ts";

/** The program's own icon, which it can choose freely, or that of Windows for
 *  programs without one. */
export function ProcessIcon({ capture, process }: { capture: Capture; process: Process | undefined }) {
  // Those that cannot be drawn.
  const [bad, setBad] = useState<string[]>([]);
  const image = [capture.icons.get(process?.icon ?? -1), capture.defaultIcon].find((i) => i && !bad.includes(i));
  if (!image) return <Program />;
  return <img className="program" src={image} alt="" draggable={false} onError={() => setBad([...bad, image])} />;
}

/** Marks this tool's own traffic, which is never hidden. */
export function OwnTag({ capture, process, ownPid }: {
  capture: Capture;
  process: Process | undefined;
  ownPid: number;
}) {
  if (!capture.isOwn(process, ownPid)) return null;
  return <b className="tag own" title="This tool, not one of the investigated programs">NetTrace</b>;
}

/** Several services can share a process, and nothing tells which one made a
 *  connection, so all are named. */
export function Services({ process }: { process: Process | undefined }) {
  return process?.services.length ? <em className="services">({serviceNames(process)})</em> : null;
}
