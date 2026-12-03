import { defineConfig } from "vite";

export default defineConfig({
  esbuild: {
    jsx: "transform",
    jsxFactory: "_h",
    jsxFragment: "_F",
    jsxInject: 'import { h as _h, Fragment as _F } from "preact";',
    legalComments: "none",
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:18080",
      "/healthz": "http://127.0.0.1:18080",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    target: "es2022",
    minify: "esbuild",
    cssMinify: true,
    modulePreload: { polyfill: false },
  },
});
