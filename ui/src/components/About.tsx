import { useEffect, useRef } from "react";
import { version } from "../../package.json";
import { Beetle, Lens, Warning } from "./icons.tsx";

const USES = [
  { Icon: Warning, name: "Incident response", text: "Find the process behind a suspicious connection" },
  { Icon: Beetle, name: "Malware analysis", text: "See which addresses and domains a sample contacts" },
  { Icon: Lens, name: "Security research", text: "Watch which servers an application connects to" },
];

/** What NetTrace is for and who built it. No web links: NetTrace runs as
 *  Administrator, and must not start a browser. */
export function About({ onClose }: { onClose: () => void }) {
  const box = useRef<HTMLDialogElement>(null);
  useEffect(() => { box.current?.showModal(); }, []);
  const close = () => box.current?.close();
  return (
    <dialog className="about" ref={box} aria-labelledby="about" onClose={onClose}
      onClick={(e) => { if (e.target === box.current) close(); }}
      // Our own menu would open behind this window.
      onContextMenu={(e) => { e.preventDefault(); e.stopPropagation(); }}>
      <div className="sides">
        <section className="who">
          <Logo />
          <h1 id="about">NetTrace</h1>
          <p>Version {version}</p>
          <p className="last">Built by<br /><b>Vignesh Subramanian</b></p>
          <p>MIT licence, open source, without warranty</p>
        </section>
        <section className="what">
          <p>Shows which process is behind every network connection and DNS lookup it sees on this computer.</p>
          <p>It only watches. It does not change, block or decrypt any traffic.</p>
          <ul>
            {USES.map(({ Icon, name, text }) => (
              <li key={name}><Icon /><div><b>{name}</b><br /><em>{text}</em></div></li>
            ))}
          </ul>
          <p className="privacy">
            NetTrace itself sends nothing. Microsoft's WebView2, which draws this window, may contact Microsoft.
          </p>
          <button autoFocus onClick={close}>Close</button>
        </section>
      </div>
    </dialog>
  );
}

/** As in assets/logo.svg. */
function Logo() {
  return (
    <svg viewBox="0 0 512 512" width="64" height="64" aria-hidden="true">
      <rect x="6" y="6" width="500" height="500" rx="112" fill="#262626" stroke="#4A4A4A" strokeWidth="8" />
      <path d="M256 256V76A180 180 0 0 1 436 256Z" fill="#4E74A0" />
      <circle cx="256" cy="256" r="180" fill="none" stroke="#F2F2F2" strokeWidth="36" />
      <circle cx="256" cy="256" r="38" fill="#F2F2F2" />
    </svg>
  );
}
