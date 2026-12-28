// Donne à l'écran de démarrage, et à lui seul, le même lien avec l'application que sous Windows (WebView2).
const { contextBridge, ipcRenderer } = require("electron");
if (location.protocol === "demarrage:")
  // « chrome » existe déjà dans la page : « exposeInMainWorld » refuserait ce nom.
  contextBridge.executeInMainWorld({
    func: (envoyer, suivre) => {
      chrome.webview = { postMessage: envoyer, addEventListener: (_, montrer) => suivre((data) => montrer({ data })) };
    },
    args: [
      (message) => ipcRenderer.send("message", message),
      (montrer) => ipcRenderer.on("etat", (_, m) => montrer(m)),
    ],
  });
