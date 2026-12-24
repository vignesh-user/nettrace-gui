import type { Status } from "../capture/types.ts";
import { counted, number, offset, STATES, visible } from "../lib/format.ts";

export function StatusBar({ status: s, connections, lookups }: {
  status: Status;
  connections: number;
  lookups: number;
}) {
  return (
    <footer>
      <span className={s.state}>{STATES[s.state]}</span>
      <span>{counted(connections, "connection")}</span>
      <span>{counted(lookups, "DNS lookup")}</span>
      <span>{counted(s.events, "event")}</span>
      <span className={s.lost_events + s.lost_buffers > 0 ? "lost" : ""}
        title="Events Windows could not deliver">
        {number(s.lost_events)} lost{s.lost_buffers > 0 && ` + ${number(s.lost_buffers)} buffers`}
      </span>
      <span className={s.dropped_events > 0 ? "lost" : ""}
        title="Events NetTrace could not process">{number(s.dropped_events)} dropped</span>
      {s.evicted > 0 && (
        <span className="lost" title="Oldest rows removed to limit memory use">
          {number(s.evicted)} old rows removed
        </span>
      )}
      {connections + lookups > 0 && (s.unsaved
        ? <span className="caution" title="Closing NetTrace discards what is not saved">Not saved</span>
        : <span title="Everything here is in the saved file">Saved</span>)}
      <span className="end" title="All times here are in this computer's timezone. Saved files have them in UTC">Local time, {offset(Date.now())}</span>
      <span>{visible(s.host)}</span>
    </footer>
  );
}
