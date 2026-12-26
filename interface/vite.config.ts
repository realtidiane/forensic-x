import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// En développement, reproduit la passerelle : une seule adresse pour l'interface, l'API et Keycloak.
export default defineConfig({
  plugins: [react()],
  // Une police glissée dans la feuille de style serait refusée par la passerelle (font-src).
  build: { assetsInlineLimit: 0 },
  server: {
    proxy: {
      "/api/liens": "http://127.0.0.1:8001",
      "/api/rapport": "http://127.0.0.1:8001",
      "/api/pistes": "http://127.0.0.1:8001",
      "/api/analyses": "http://127.0.0.1:8001",
      "/api/chronologie": "http://127.0.0.1:8001",
      "/api/question": "http://127.0.0.1:8001",
      "/api/recherche": "http://127.0.0.1:8001",
      "/api/exports": "http://127.0.0.1:8001",
      "/api": "http://127.0.0.1:8000",
      "/realms": { target: "http://127.0.0.1:8180", xfwd: true },
      "/resources": { target: "http://127.0.0.1:8180", xfwd: true },
    },
  },
});
