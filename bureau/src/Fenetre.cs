using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace ForensicX;

/// <summary>La fenêtre : l'écran de démarrage, puis l'interface de la plateforme, sans rien y changer.</summary>
internal sealed class Fenetre : Form
{
    private const string Accueil = "https://demarrage.example/demarrage.html";
    // La barre de titre suit le thème de la page : choisi dans l'application, sinon celui de Windows.
    private const string SuivreTheme = """
        (() => {
          const clair = matchMedia("(prefers-color-scheme: light)");
          const dire = () => chrome.webview.postMessage(
            "theme:" + (document.documentElement.dataset.theme || (clair.matches ? "jour" : "nuit")));
          const suivre = () => {
            new MutationObserver(dire).observe(document.documentElement, { attributeFilter: ["data-theme"] });
            clair.addEventListener("change", dire);
            dire();
          };
          document.readyState === "loading" ? addEventListener("DOMContentLoaded", suivre) : suivre();
        })();
        """;

    private readonly WebView2 vue = new() { Dock = DockStyle.Fill };
    private readonly CancellationTokenSource fermeture = new();
    private readonly string fichierPlace = Path.Combine(Programme.Donnees, "fenetre.txt");
    private Certificat? racine;
    private string etat = "";
    private bool enDemarrage;
    private bool surPlateforme;
    private bool enInstallation;
    private bool repasserDevant;
    private readonly Docker docker = Programme.Moteur();
    private string? clesReprises;
    private Dictionary<string, object>? compte;
    private bool fermer;
    private bool demandeFermeture;
    private DateTime ouverte = DateTime.MinValue;

    public Fenetre()
    {
        Text = Programme.Nom;
        using (var icone = typeof(Fenetre).Assembly.GetManifestResourceStream("icone.ico")) Icon = new Icon(icone);
        AutoScaleMode = AutoScaleMode.Dpi;
        MinimumSize = new Size(900, 560);
        Peindre(jour: ThemeClairDeWindows());
        ReprendrePlace();
        Controls.Add(vue);
    }

    protected override async void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        try
        {
            await Preparer();
        }
        catch (WebView2RuntimeNotFoundException)
        {
            Programme.Dire("Il manque « Microsoft Edge WebView2 Runtime », livré avec Windows 11.\n\n"
                + "Installez-le depuis le site de Microsoft, puis rouvrez FORENSIC-X.");
            Abandonner();
            return;
        }
        catch (Exception x) when (x is COMException or UnauthorizedAccessException or IOException)
        {
            if (IsDisposed || fermer) return;
            Programme.Dire("La fenêtre n'a pas pu s'ouvrir : " + x.Message);
            Abandonner();
            return;
        }
        await Demarrer(relancer: false);
    }

    private async Task Preparer()
    {
        var environnement = await CoreWebView2Environment.CreateAsync(null, Path.Combine(Programme.Donnees, "navigateur"),
            new CoreWebView2EnvironmentOptions("--disable-background-networking", "fr")
            {
                // Une image de la mémoire de la page peut contenir des noms d'affaires : elle reste ici.
                IsCustomCrashReportingEnabled = true,
            });
        await vue.EnsureCoreWebView2Async(environnement);
        var web = vue.CoreWebView2;
        web.Settings.AreDevToolsEnabled = false;
        web.Settings.IsGeneralAutofillEnabled = false;
        web.Settings.IsPasswordAutosaveEnabled = false;
        web.Settings.IsStatusBarEnabled = false;
        web.Settings.IsSwipeNavigationEnabled = false;
        // SmartScreen enverrait à Microsoft l'empreinte et l'adresse des fichiers exportés.
        web.Settings.IsReputationCheckingRequired = false;
        web.SetVirtualHostNameToFolderMapping("demarrage.example",
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "page"), CoreWebView2HostResourceAccessKind.Deny);
        web.ServerCertificateErrorDetected += VerifierCertificat;
        web.NavigationStarting += FiltrerNavigation;
        web.NavigationCompleted += SuivreNavigation;
        web.NewWindowRequested += (_, e) => e.Handled = true;
        web.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
        web.WebMessageReceived += Recevoir;
        web.ProcessFailed += SignalerPanne;
        await web.AddScriptToExecuteOnDocumentCreatedAsync(SuivreTheme);
    }

    private async Task Demarrer(bool relancer)
    {
        if (enDemarrage) return;
        enDemarrage = true;
        surPlateforme = false;
        repasserDevant = true;
        try
        {
            docker.Retenir();
            var demarrage = new Demarrage(docker, Programme.Adresse, Path.Combine(Programme.Donnees, "passerelle.crt"),
                (etape, detail) => DireEtape("etape", (int)etape, detail));
            var installation = Installation();
            if (installation.Interrompue)
            {
                await docker.VerifierWindows(fermeture.Token);
                if (docker.Present) await demarrage.AttendreMoteur(fermeture.Token);
                Proposer("", "", reprise: true);
                return;
            }
            try { racine = await installation.Ouvrir(demarrage, relancer, fermeture.Token); }
            catch (Blocage b) when (b.Absente)
            {
                await installation.Verifier(fermeture.Token);
                Proposer(await installation.Reserves(fermeture.Token), "", reprise: false);
                return;
            }
            surPlateforme = true;
            ouverte = DateTime.UtcNow;
            vue.CoreWebView2.Navigate(Programme.Adresse.AbsoluteUri);
        }
        catch (OperationCanceledException) { /* la fenêtre se ferme */ }
        catch (Blocage b) { Dire(b); }
        catch (Exception x) when (!fermer)
        {
            Dire(new Blocage("FORENSIC-X n'a pas pu démarrer",
                "Réessayez. Si cela recommence, transmettez le détail ci-dessous.", x.Message));
        }
        finally { enDemarrage = false; }
    }

    private Installation Installation() => new(docker, Programme.Projet, Programme.Volume, Programme.Adresse.Port,
        Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "plateforme"), Programme.Donnees,
        (etape, detail) => DireEtape("installation", (int)etape, detail));

    private void Proposer(string reserves, string erreur, bool reprise) => Dire(new Dictionary<string, object>
    {
        ["etat"] = "installer", ["reserves"] = reserves, ["erreur"] = erreur, ["reprise"] = reprise,
        ["cles"] = clesReprises == null ? "" : Path.GetFileName(clesReprises),
    });

    private void ChoisirCles()
    {
        using var choix = new OpenFileDialog
        {
            Title = "Copie des clés d'une ancienne installation de FORENSIC-X", Filter = "Archive|*.tar",
        };
        clesReprises = choix.ShowDialog(this) == DialogResult.OK ? choix.FileName : null;
        var bonnes = clesReprises == null || ForensicX.Installation.SontDesCles(clesReprises);
        if (!bonnes) clesReprises = null;
        Proposer("", bonnes ? "" : "Ce fichier n'est pas une copie des clés de FORENSIC-X.", reprise: false);
    }

    /// <summary>Installe la plateforme. <paramref name="demande"/> : les champs de l'écran, ignorés pour une reprise.</summary>
    private async Task Installer(string demande)
    {
        if (enDemarrage) return;
        var installation = Installation();
        PremierCompte? premier = null;
        var symboles = false;
        if (!installation.Interrompue)
        {
            var champs = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(demande);
            string Lire(string nom) => champs[nom].ToString().Trim();
            premier = new PremierCompte(Lire("identifiant"), Lire("prenom"), Lire("nom"), Lire("courriel"));
            symboles = champs["symboles"] is true;
            if (premier.Erreur is { } erreur)
            {
                Proposer("", erreur, reprise: false);
                return;
            }
        }
        enDemarrage = enInstallation = true;
        // Le PC ne doit pas se mettre en veille au milieu ; l'écran, lui, peut s'éteindre.
        SetThreadExecutionState(0x80000001);
        try
        {
            var (identifiant, motDePasse, sansTables) = await installation.Installer(premier, symboles, premier == null ? null : clesReprises, fermeture.Token);
            clesReprises = null;
            compte = new Dictionary<string, object>
            {
                ["etat"] = "compte", ["identifiant"] = identifiant, ["motDePasse"] = motDePasse, ["erreur"] = "",
                ["sansTables"] = sansTables != "",
            };
            Dire(compte);
        }
        catch (OperationCanceledException) { /* la fenêtre se ferme */ }
        catch (Blocage b) { Dire(b); }
        catch (Exception x) when (!fermer)
        {
            Dire(new Blocage("L'installation s'est arrêtée", "Réessayez : ce qui est fait n'est pas à refaire.", x.Message));
        }
        finally
        {
            SetThreadExecutionState(0x80000000);
            enDemarrage = enInstallation = false;
        }
    }

    /// <summary>Demande à Windows d'installer WSL. La personne donne elle-même l'accord d'administrateur.</summary>
    private async Task PreparerWindows()
    {
        if (enDemarrage) return;
        enDemarrage = true;
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                "/c \"(wsl --install --no-distribution & wsl --update) || pause\"") { UseShellExecute = true, Verb = "runas" });
            await Task.Run(p.WaitForExit);
            Dire(new Blocage("Redémarrez le PC",
                "Windows finit de se préparer au redémarrage. Rouvrez ensuite FORENSIC-X pour l'installer."));
        }
        catch (Win32Exception x)
        {
            Dire(new Blocage("Windows n'a pas été préparé", "L'accord d'un administrateur de ce PC est nécessaire.", x.Message, windows: true));
        }
        finally { enDemarrage = false; }
    }

    private async Task CopierCles()
    {
        if (compte is not { } montre) return;
        using var choix = new SaveFileDialog
        {
            Title = "Copie des clés de FORENSIC-X", FileName = "forensicx-cles.tar", Filter = "Archive|*.tar",
        };
        montre["erreur"] = "";
        if (choix.ShowDialog(this) == DialogResult.OK)
            try
            {
                await Installation().CopierCles(choix.FileName, fermeture.Token);
                compte = null;
                await Demarrer(relancer: false);
                return;
            }
            catch (OperationCanceledException) { return; }
            catch (Blocage b) { montre["erreur"] = $"{b.Message}. {b.Conseil} {b.Detail}"; }
        Dire(montre);
    }

    private void DireEtape(string etat, int etape, string detail) =>
        Dire(new Dictionary<string, object> { ["etat"] = etat, ["etape"] = etape, ["detail"] = detail });

    private void Dire(Blocage b) =>
        Dire(new Dictionary<string, object>
        {
            ["etat"] = "blocage", ["titre"] = b.Message, ["conseil"] = b.Conseil, ["detail"] = b.Detail, ["arretee"] = b.Arretee,
            ["windows"] = b.Windows,
        });

    /// <summary>Montre un état sur l'écran de démarrage, en l'ouvrant s'il ne l'est pas encore.</summary>
    private void Dire(Dictionary<string, object> message)
    {
        if (fermer) return;
        var ouvrir = etat == "";
        etat = new JavaScriptSerializer().Serialize(message);
        if (ouvrir) vue.CoreWebView2.Navigate(Accueil);
        else if (EstAccueil(vue.CoreWebView2.Source)) vue.CoreWebView2.PostWebMessageAsJson(etat);
    }

    private void VerifierCertificat(object _, CoreWebView2ServerCertificateErrorDetectedEventArgs e)
    {
        e.Action = CoreWebView2ServerCertificateErrorAction.Cancel;
        // Un nom faux, une date passée ou une révocation ne sont jamais acceptés.
        if (e.ErrorStatus != CoreWebView2WebErrorStatus.CertificateIsInvalid || !EstPlateforme(e.RequestUri)) return;
        var chaine = e.ServerCertificate.PemEncodedIssuerCertificateChain.Select(pem => Certificat.Decoder(pem)).ToList();
        if (racine?.Signe(e.ServerCertificate.ToX509Certificate2(), chaine) == true)
            e.Action = CoreWebView2ServerCertificateErrorAction.AlwaysAllow;
    }

    /// <summary>La fenêtre ne montre que la plateforme, jamais une page venue d'ailleurs. Le retour en arrière ne
    /// ramène pas non plus à l'écran de démarrage.</summary>
    private void FiltrerNavigation(object _, CoreWebView2NavigationStartingEventArgs e) =>
        e.Cancel = surPlateforme
            ? !EstPlateforme(e.Uri) && !e.Uri.StartsWith("blob:" + Programme.Adresse, StringComparison.Ordinal)
            : !EstAccueil(e.Uri);

    private async void SuivreNavigation(object _, CoreWebView2NavigationCompletedEventArgs e)
    {
        if (e.IsSuccess || !surPlateforme || e.WebErrorStatus is not (CoreWebView2WebErrorStatus.CannotConnect
            or CoreWebView2WebErrorStatus.ConnectionAborted or CoreWebView2WebErrorStatus.ConnectionReset
            or CoreWebView2WebErrorStatus.Disconnected or CoreWebView2WebErrorStatus.ServerUnreachable
            or CoreWebView2WebErrorStatus.Timeout or CoreWebView2WebErrorStatus.ErrorHttpInvalidServerResponse)) return;
        // La plateforme s'est arrêtée pendant l'utilisation : l'écran de démarrage reprend la main.
        etat = "";
        surPlateforme = false;
        if (DateTime.UtcNow - ouverte < TimeSpan.FromSeconds(10))
            Dire(new Blocage("FORENSIC-X ne répond plus",
                "Il répondait à l'instant. Attendez une minute, puis réessayez.", e.WebErrorStatus.ToString()));
        else
            await Demarrer(relancer: false);
    }

    private async void Recevoir(object _, CoreWebView2WebMessageReceivedEventArgs e)
    {
        string message;
        try { message = e.TryGetWebMessageAsString(); }
        catch (ArgumentException) { return; }
        if (message is "theme:jour" or "theme:nuit") Peindre(message == "theme:jour");
        else if (!EstAccueil(e.Source)) return;
        else if (message == "pret") vue.CoreWebView2.PostWebMessageAsJson(etat);
        else if (message.StartsWith("installer:", StringComparison.Ordinal)) await Installer(message.Substring(10));
        else if (message == "choisir-cles") ChoisirCles();
        else if (message == "cles") await CopierCles();
        else if (message == "windows") await PreparerWindows();
        else if (message is "reessayer" or "relancer") await Demarrer(relancer: message == "relancer");
    }

    private void SignalerPanne(object _, CoreWebView2ProcessFailedEventArgs e)
    {
        if (e.ProcessFailedKind == CoreWebView2ProcessFailedKind.RenderProcessExited)
            BeginInvoke(new Action(vue.CoreWebView2.Reload));
        else if (e.ProcessFailedKind == CoreWebView2ProcessFailedKind.BrowserProcessExited)
            BeginInvoke(new Action(() =>
            {
                Programme.Dire("L'affichage s'est arrêté. Rouvrez FORENSIC-X : la plateforme et ses analyses continuent.");
                Abandonner();
            }));
    }

    private static bool EstPlateforme(string adresse) =>
        Uri.TryCreate(adresse, UriKind.Absolute, out var u)
        && Uri.Compare(u, Programme.Adresse, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

    private static bool EstAccueil(string adresse) => adresse == Accueil;

    /// <summary>Un dépôt en cours serait perdu : la page le signale comme à un navigateur, par « beforeunload ».</summary>
    protected override async void OnFormClosing(FormClosingEventArgs e)
    {
        base.OnFormClosing(e);
        if (enInstallation && !fermer && e.CloseReason == CloseReason.UserClosing && MessageBox.Show(this,
                "L'installation n'est pas finie. Elle reprendra à la prochaine ouverture.\n\nFermer quand même ?",
                Programme.Nom, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            e.Cancel = true;
            return;
        }
        if (fermer || e.CloseReason != CloseReason.UserClosing || !surPlateforme || vue.CoreWebView2 == null)
        {
            RetenirPlace();
            fermeture.Cancel();
            return;
        }
        e.Cancel = true;
        if (demandeFermeture) return;
        demandeFermeture = true;
        var question = vue.CoreWebView2.ExecuteScriptAsync(
            "!window.dispatchEvent(new Event('beforeunload', { cancelable: true }))");
        // Une page bloquée ne doit pas empêcher de fermer.
        var retenue = await Task.WhenAny(question, Task.Delay(1500)) == question
            && question.Status == TaskStatus.RanToCompletion && question.Result == "true";
        if (retenue && MessageBox.Show(this, "Un dépôt de preuve est en cours. Fermer maintenant l'interrompt.\n\nFermer quand même ?",
                Programme.Nom, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            demandeFermeture = false;
            return;
        }
        Abandonner();
    }

    /// <summary>Docker Desktop montre sa fenêtre en démarrant. Celle-ci repasse devant, une seule fois : la personne peut
    /// ensuite aller lire Docker Desktop, et aucune autre application n'est recouverte.</summary>
    protected override async void OnDeactivate(EventArgs e)
    {
        base.OnDeactivate(e);
        if (!enDemarrage || !repasserDevant) return;
        await Task.Delay(500); // la fenêtre qui arrive n'est pas encore connue
        if (IsDisposed || !repasserDevant) return;
        GetWindowThreadProcessId(GetForegroundWindow(), out var processus);
        try
        {
            using var p = Process.GetProcessById(processus);
            if (p.ProcessName != "Docker Desktop") return;
        }
        catch (ArgumentException) { return; }
        repasserDevant = false;
        // Windows refuse le premier plan à un programme en retrait, mais lui laisse changer sa place dans la pile.
        SetWindowPos(Handle, (IntPtr)(-1), 0, 0, 0, 0, 0x13); // HWND_TOPMOST, sans bouger ni activer
        SetWindowPos(Handle, (IntPtr)(-2), 0, 0, 0, 0, 0x13); // HWND_NOTOPMOST
        SetForegroundWindow(Handle);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        base.OnFormClosed(e);
        (docker as IDisposable)?.Dispose();
    }

    private void Abandonner()
    {
        fermer = true;
        Close();
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == Programme.Montrer)
        {
            if (WindowState == FormWindowState.Minimized) ShowWindow(Handle, 9); // SW_RESTORE
            SetForegroundWindow(Handle);
        }
        base.WndProc(ref m);
    }

    private void ReprendrePlace()
    {
        StartPosition = FormStartPosition.Manual;
        var ecran = Screen.PrimaryScreen.WorkingArea;
        Bounds = Rectangle.Inflate(ecran, -ecran.Width / 12, -ecran.Height / 12);
        WindowState = FormWindowState.Maximized;
        try
        {
            var v = File.ReadAllText(fichierPlace).Split(' ').Select(int.Parse).ToArray();
            var place = new Rectangle(v[0], v[1], v[2], v[3]);
            // L'écran d'hier peut être débranché aujourd'hui.
            if (!Screen.AllScreens.Any(s => Rectangle.Intersect(s.WorkingArea, place) is { Width: > 200, Height: > 200 })) return;
            Bounds = place;
            WindowState = v[4] == 1 ? FormWindowState.Maximized : FormWindowState.Normal;
        }
        catch (Exception e) when (e is IOException or FormatException or OverflowException or IndexOutOfRangeException
            or UnauthorizedAccessException) { }
    }

    private void RetenirPlace()
    {
        var p = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
        try
        {
            File.WriteAllText(fichierPlace,
                $"{p.X} {p.Y} {p.Width} {p.Height} {(WindowState == FormWindowState.Maximized ? 1 : 0)}");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>La couleur du menu de l'interface (--menu), pour que la barre de titre en soit la suite.</summary>
    private void Peindre(bool jour)
    {
        var fond = jour ? Color.FromArgb(0xe9, 0xed, 0xef) : Color.FromArgb(0x0a, 0x0b, 0x0d);
        var barre = jour ? Color.FromArgb(0xe2, 0xe7, 0xea) : Color.FromArgb(0x0d, 0x0f, 0x11);
        BackColor = fond;
        vue.DefaultBackgroundColor = fond;
        int sombre = jour ? 0 : 1, couleur = ColorTranslator.ToWin32(barre);
        DwmSetWindowAttribute(Handle, 20, ref sombre, 4); // DWMWA_USE_IMMERSIVE_DARK_MODE
        DwmSetWindowAttribute(Handle, 35, ref couleur, 4); // DWMWA_CAPTION_COLOR, sans effet avant Windows 11
    }

    private static bool ThemeClairDeWindows() => Microsoft.Win32.Registry.GetValue(
        @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is not 0;

    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr fenetre, int attribut, ref int valeur, int taille);
    [DllImport("kernel32.dll")] private static extern uint SetThreadExecutionState(uint etat);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr fenetre);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr fenetre, out int processus);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr fenetre, IntPtr apres, int x, int y, int l, int h, uint options);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr fenetre, int commande);
}
