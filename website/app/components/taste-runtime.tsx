"use client";

import { useEffect } from "react";

declare global {
  interface Window {
    __tasteRuntimeLoaded?: boolean;
  }
}

const MODULE_SCRIPTS = [
  "/assets/system.js",
  "/assets/motion/motion.js",
  "/assets/layout/layout.js",
  "/assets/diagrams/mount.js",
];

export function TasteRuntime() {
  useEffect(() => {
    if (window.__tasteRuntimeLoaded) return;
    window.__tasteRuntimeLoaded = true;

    const loaded: HTMLScriptElement[] = [];
    for (const src of MODULE_SCRIPTS) {
      const s = document.createElement("script");
      s.type = "module";
      s.src = src;
      document.body.appendChild(s);
      loaded.push(s);
    }

    return () => {
      for (const s of loaded) {
        if (s.parentNode) s.parentNode.removeChild(s);
      }
      window.__tasteRuntimeLoaded = false;
    };
  }, []);

  return null;
}
