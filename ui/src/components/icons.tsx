// Drawn here so that no icon package or font is needed. 16 x 16, in the
// colour of the surrounding text. Always next to a label, or on a button
// that has one.
import type { ReactNode } from "react";

const icon = (shape: ReactNode) => () => (
  <svg className="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{shape}</svg>
);

export const Play = icon(<path d="M4.5 2.8v10.4L13 8z" fill="currentColor" />);
export const Stop = icon(<rect x="3.5" y="3.5" width="9" height="9" rx="1.2" fill="currentColor" />);
export const Bin = icon(<path d="M2.5 4.2h11M6 4V2.5h4V4M4 4.2l.6 9.3h6.8l.6-9.3M6.7 6.8v4M9.3 6.8v4" />);
export const Disk = icon(<path d="M2.8 2.8h8.4l2 2v8.4H2.8zM5 2.8v3.4h5V2.8M5 13.2V9h6v4.2" />);
export const Folder = icon(<path d="M1.9 12.8V3.4h4.4l1.5 1.8h6.3v7.6z" />);
export const Copy = icon(<path d="M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3" />);
export const Flag = icon(<path d="M4 14V2.4h8.2L10.4 5.6l1.8 3.2H4" />);
export const Close = icon(<path d="M4 4l8 8M12 4l-8 8" />);
export const Check = icon(<path d="M3 8.5l3.2 3.2L13 4.8" />);
export const Timeline = icon(<path d="M2 4h1.2M2 8h1.2M2 12h1.2M5.8 4H14M5.8 8H14M5.8 12H14" />);
export const Globe = icon(<><circle cx="8" cy="8" r="6.1" /><path d="M1.9 8h12.2M8 1.9c4 4.2 4 8 0 12.2M8 1.9c-4 4.2-4 8 0 12.2" /></>);
export const Warning = icon(<path d="M8 2.2l6.2 11.3H1.8zM8 6.6v3.2M8 11.6v.1" />);
export const Info = icon(<><circle cx="8" cy="8" r="6.1" /><path d="M8 7.4v3.7M8 4.9v.1" /></>);
export const Lens = icon(<><circle cx="7" cy="7" r="4.4" /><path d="M10.3 10.3l3.5 3.5" /></>);
export const Beetle = icon(<><rect x="5" y="5" width="6" height="8.4" rx="3" /><path d="M8 7.6v5.8M5.8 5.4C5.8 2 10.2 2 10.2 5.4M5 7.3L2.6 5.9M5 9.5H2.2M5 11.4l-2.2 1.7M11 7.3l2.4-1.4M11 9.5h2.8M11 11.4l2.2 1.7" /></>);
export const Pause = icon(<path d="M5.5 3.5v9M10.5 3.5v9" strokeWidth="2.2" />);
export const Down = icon(<path d="M8 2.5v7.5M4.8 7L8 10.2 11.2 7M3 13.3h10" />);
export const Side = icon(<><rect x="2.2" y="2.8" width="11.6" height="10.4" rx=".8" /><path d="M6.4 2.8v10.4" /></>);
export const Funnel = icon(<path d="M2.2 3h11.6L9.5 8.3V13l-3-1.5V8.3z" />);
/** For programs without an icon, if that of Windows cannot be read. */
export const Program = icon(<><rect x="2" y="3" width="12" height="10" rx=".8" /><path d="M2 5.8h12" /></>);
export const Contrast = icon(<><circle cx="8" cy="8" r="5.6" /><path d="M8 2.4a5.6 5.6 0 0 1 0 11.2z" fill="currentColor" /></>);
