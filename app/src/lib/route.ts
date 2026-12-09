// The three pages live behind the part of the address after "#", so the app needs no server rules
// and works from any folder.
import { useSyncExternalStore } from "react";

export type Route = "vaults" | "open" | "settings";
const PATHS: Record<Route, string> = { vaults: "#/", open: "#/open", settings: "#/settings" };

const read = (): Route => {
  const h = window.location.hash.replace(/^#\/?/, "").split(/[/?]/)[0];
  return h === "open" || h === "settings" ? h : "vaults";
};
const subscribe = (fn: () => void) => {
  window.addEventListener("hashchange", fn);
  return () => window.removeEventListener("hashchange", fn);
};

export const useRoute = (): Route => useSyncExternalStore(subscribe, read, read);
export const href = (r: Route) => PATHS[r];
export function go(r: Route): void {
  window.location.hash = PATHS[r].slice(1);
  window.scrollTo(0, 0);
}
