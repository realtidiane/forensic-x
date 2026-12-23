import "@fontsource-variable/atkinson-hyperlegible-next";
import "@fontsource-variable/atkinson-hyperlegible-mono";
import "./style.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Administration } from "./administration/Administration";
import { Application } from "./Application";
import { appeler, keycloak, type Moi } from "./service";
import { appliquerTheme } from "./theme";

appliquerTheme();
const racine = createRoot(document.getElementById("racine")!);

function Arret({ message }: { message: string }) {
  return (
    <main className="arret">
      <h1>Accès impossible</h1>
      <p>{message}</p>
      <button onClick={() => (keycloak.authenticated ? keycloak.logout() : location.reload())}>
        {keycloak.authenticated ? "Se déconnecter" : "Réessayer"}
      </button>
    </main>
  );
}

try {
  await keycloak.init({ onLoad: "login-required", pkceMethod: "S256", checkLoginIframe: false });
  const moi = await appeler<Moi>("GET", "/moi");
  racine.render(
    <StrictMode>
      {moi.roles.includes("administrateur") ? <Administration moi={moi} /> : <Application moi={moi} />}
    </StrictMode>,
  );
} catch (e) {
  racine.render(
    <Arret message={e instanceof Error ? e.message : "Le service de connexion ne répond pas."} />,
  );
}
