import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { Contrast } from "./icons.tsx";

const THEMES = { system: "System theme", light: "Light theme", dark: "Dark theme" };
type Theme = keyof typeof THEMES;

/** Starts as "system" every time: the app stores no settings. */
export function ThemeMenu() {
  const [theme, setTheme] = useState<Theme>("system");
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    const system = matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark = theme === "system" ? system.matches : theme === "dark";
      // The title bar. Only cosmetic, so a failure does not matter.
      invoke("set_theme", { theme: theme === "system" ? null : theme, dark }).catch(() => {});
    };
    apply();
    system.addEventListener("change", apply);
    return () => system.removeEventListener("change", apply);
  }, [theme]);
  return (
    <label className="menu" title="Theme">
      <Contrast />
      <select aria-label="Theme" value={theme} onChange={(e) => setTheme(e.target.value as Theme)}>
        {Object.entries(THEMES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select>
    </label>
  );
}
