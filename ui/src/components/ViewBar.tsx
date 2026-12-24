import { Down, Flag, Globe, Pause, Play, Timeline as List } from "./icons.tsx";

export type View = "timeline" | "dns";
/** Which connections to show, by where the remote side is. */
const SCOPES = { all: "All", external: "External", internal: "Internal" };
export type ScopeChoice = keyof typeof SCOPES;
const SCOPE_HELP: Record<ScopeChoice, string> = {
  all: "Show connections to any address",
  external: "Show only connections with public addresses",
  internal: "Show only connections with private, loopback, link-local and multicast addresses",
};

/** The tabs, and what limits or moves the rows below them. */
export function ViewBar({
  view, onView, count, scope, onScope, marked, onMarked, sorted, follow, onFollow, paused, active, onPause,
}: {
  view: View;
  onView: (view: View) => void;
  /** How many rows are left, if these buttons hide some. */
  count: string | undefined;
  scope: ScopeChoice;
  onScope: (scope: ScopeChoice) => void;
  marked: boolean;
  onMarked: () => void;
  sorted: boolean;
  follow: boolean;
  onFollow: () => void;
  paused: boolean;
  /** A capture is running. */
  active: boolean;
  onPause: () => void;
}) {
  return (
    <div className="tabs">
      <div role="tablist" aria-label="Views">
        <button role="tab" aria-selected={view === "timeline"} onClick={() => onView("timeline")}>
          <List />Timeline
        </button>
        <button role="tab" aria-selected={view === "dns"} onClick={() => onView("dns")}>
          <Globe />DNS
        </button>
      </div>
      <div className="tools">
        {count !== undefined && <span role="status">{count}</span>}
        {view === "timeline" && (
          <div className="choice" role="group" aria-label="Remote address">
            {(Object.keys(SCOPES) as ScopeChoice[]).map((s) => (
              <button key={s} aria-pressed={s === scope} title={SCOPE_HELP[s]}
                onClick={() => onScope(s)}>{SCOPES[s]}</button>
            ))}
          </div>
        )}
        <button aria-pressed={marked} title="Show only the rows you bookmarked"
          onClick={onMarked}><Flag />Bookmarks</button>
        <button aria-pressed={follow && !sorted} disabled={sorted} onClick={onFollow}
          title={sorted ? "Works only in time order, with the oldest row first"
            : "Stay at the newest row. Selecting a row or scrolling up turns this off."}>
          <Down />Auto-scroll
        </button>
        <button aria-pressed={paused} disabled={!paused && !active}
          title="Stop adding rows to the view. The capture goes on."
          onClick={onPause}>
          {paused ? <><Play />Resume view</> : <><Pause />Pause view</>}
        </button>
      </div>
    </div>
  );
}
