import "@fontsource-variable/mona-sans/wdth.css";
import "@fontsource-variable/jetbrains-mono";
import "./style.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Administration } from "./administration/Administration";
import { Application } from "./Application";
import { appeler, deconnecter, keycloak, type Moi } from "./service";
import { appliquerTheme } from "./theme";

appliquerTheme();
const racine = createRoot(document.getElementById("racine")!);

function Arret({ message }: { message: string }) {
  return (
    <main className="arret">
      <h1>Accès impossible</h1>
      <p>{message}</p>
      <button onClick={() => (keycloak.authenticated ? deconnecter() : location.reload())}>
        {keycloak.authenticated ? "Se déconnecter" : "Réessayer"}
      </button>
    </main>
  );
}

try {
  await keycloak.init({ onLoad: "login-required", pkceMethod: "S256", checkLoginIframe: false });
  const afficher = async () => {
    const moi = await appeler<Moi>("GET", "/moi");
    const Espace = moi.roles.includes("administrateur") ? Administration : Application;
    racine.render(<StrictMode><Espace moi={moi} relireMoi={relireMoi} /></StrictMode>);
  };
  /** Le nom vient du jeton : après un changement, il en faut un neuf. */
  const relireMoi = async () => {
    await keycloak.updateToken(-1);
    await afficher();
  };
  await afficher();
} catch (e) {
  racine.render(
    <Arret message={e instanceof Error ? e.message : "Le service de connexion ne répond pas."} />,
  );
}
