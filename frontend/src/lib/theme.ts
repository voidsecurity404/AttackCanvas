// Theme is set on <html data-theme> before first paint by an inline script in
// index.html. These helpers read and change it at runtime and persist the
// choice. The CSS lives in style.css (dark is the default; html[data-theme=
// "light"] overrides it).
export type Theme = "dark" | "light";

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

export function setTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem("theme", t);
  } catch {
    // private mode / storage disabled — the choice just won't persist.
  }
}

export function toggleTheme(): Theme {
  const next: Theme = currentTheme() === "dark" ? "light" : "dark";
  setTheme(next);
  return next;
}
