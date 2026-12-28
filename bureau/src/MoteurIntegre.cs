using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace ForensicX;

/// <summary>Le moteur Docker livré avec l'application, dans un Linux à elle (WSL 2). Docker Desktop n'est pas utilisé.
/// Un Linux déjà créé n'est jamais remplacé ni effacé : il porte les clés et les preuves.</summary>
public class MoteurIntegre(string wsl, string nom, string projet, string outil, int port, string systeme, string dossier,
    Func<bool> dejaCree, Func<double> memoireDuPc) : Docker(wsl, projet), IDisposable
{
    private readonly string wsl = wsl, projet = projet;
    private Process? fenetre, veilleur;

    public override bool Present => dejaCree();
    public override (string Titre, string Conseil) Muet => ("Le moteur de FORENSIC-X ne démarre pas",
        "Redémarrez le PC, puis réessayez. Vos données ne sont pas touchées.");

    public override Commande Commande(string arguments) => Dans("docker " + arguments);
    private Commande Dans(string commande) => new(wsl, Arguments(commande));
    private string Arguments(string commande) => $"-d {nom} -u root --cd / --exec {commande}";

    /// <summary>« C:\Dossier » vu depuis ce Linux.</summary>
    public override string Chemin(string windows) => windows.Length > 2 && windows[1] == ':'
        ? $"/mnt/{char.ToLowerInvariant(windows[0])}{windows.Substring(2).Replace('\\', '/')}" : windows;

    /// <summary>Un moteur en train de s'arrêter répond encore : il ne compte pas comme prêt.</summary>
    public override async Task<bool> MoteurPret(CancellationToken arret) =>
        (await Dans("forensicx-moteur pret").Lancer(30, arret)).Code == 0;

    /// <summary>Signale la fenêtre au veilleur, qui n'arrête rien tant qu'elle est ouverte.</summary>
    public override void Retenir()
    {
        if (!Present || fenetre is { HasExited: false }) return;
        fenetre?.Dispose();
        fenetre = Ouvrir("forensicx-moteur fenetre", entree: true);
    }

    /// <summary>Ce Linux n'est jamais recréé : sans cela, une correction du veilleur n'atteindrait pas un PC déjà installé.</summary>
    protected override async Task AvantDeLancer(CancellationToken arret)
    {
        using var script = File.OpenRead(Path.Combine(Path.GetDirectoryName(systeme)!, "forensicx-moteur"));
        var depot = Dans("sh -c \"cd /usr/local/bin && cat > .neuf && chmod 755 .neuf && mv .neuf forensicx-moteur\"");
        depot.Entree = script;
        var fait = await depot.Lancer(120, arret);
        if (fait.Code != 0) throw new Blocage(Muet.Titre, Muet.Conseil, fait.Erreur);
    }

    /// <summary>Le veilleur survit à la fenêtre : une analyse longue finit sans elle.</summary>
    public override void LancerMoteur()
    {
        Retenir();
        if (veilleur is { HasExited: false }) return;
        veilleur?.Dispose();
        veilleur = Ouvrir($"forensicx-moteur veiller {projet} {port} {outil}", entree: false);
    }

    private Process Ouvrir(string commande, bool entree)
    {
        var lancement = ForensicX.Commande.Preparer(wsl, Arguments(commande));
        lancement.RedirectStandardInput = entree;
        // Le dossier de l'application resterait sinon occupé après sa fermeture.
        lancement.WorkingDirectory = Environment.SystemDirectory;
        return Process.Start(lancement)!;
    }

    public override async Task<string> Journal(CancellationToken arret) =>
        (await Dans("tail -n 15 /var/log/dockerd.log").Lancer(20, arret)).Sortie;

    /// <summary>Sans WSL 2, wsl.exe n'est qu'un raccourci qui propose de l'installer.</summary>
    public override async Task VerifierWindows(CancellationToken arret)
    {
        if (!Present && (await new Commande(wsl, "--version").Lancer(30, arret)).Code != 0)
            throw new Blocage("Windows doit être préparé",
                "FORENSIC-X utilise un composant gratuit de Windows, WSL. Windows va demander l'accord d'un administrateur, puis "
                + "le télécharger chez Microsoft. Redémarrez ensuite le PC et rouvrez FORENSIC-X.", windows: true);
    }

    /// <summary>WSL donne au plus la moitié de la mémoire du PC à tous ses Linux.</summary>
    public override async Task<double> Memoire(CancellationToken arret) =>
        Present ? await base.Memoire(arret) : memoireDuPc() / 2;

    public override async Task Creer(CancellationToken arret)
    {
        if (Present) return;
        await VerifierWindows(arret);
        // Sans taille donnée, son disque annonce 1 To. Ramené à la place réelle, la plateforme refuse un dépôt trop gros au lieu
        // de remplir Windows. À la création seulement : WSL refuse ensuite tant qu'un autre Linux du PC tourne.
        var libres = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(dossier))!).AvailableFreeSpace >> 30;
        var cree = await new Commande(wsl, $"--install --from-file \"{systeme}\" --name {nom} --location \"{dossier}\" "
            + $"--vhd-size {Math.Max(30, libres - 15)}GB --no-launch --version 2").Lancer(1800, arret);
        // Un WSL plus ancien ne connaît pas ces options : le disque annonce alors 1 To.
        if (cree.Code != 0)
            cree = await new Commande(wsl, $"--import {nom} \"{dossier}\" \"{systeme}\" --version 2").Lancer(1800, arret);
        if (cree.Code != 0)
            throw new Blocage("Le moteur de FORENSIC-X n'a pas pu être créé",
                "Si Windows vient d'être préparé, redémarrez le PC. Sinon, la virtualisation est peut-être désactivée dans les "
                + "réglages de démarrage du PC (BIOS ou UEFI).", (cree.Sortie + "\n" + cree.Erreur).Trim());
    }

    public void Dispose()
    {
        try { fenetre?.StandardInput.Close(); } catch (IOException) { /* déjà fermé */ }
        fenetre?.Dispose();
        veilleur?.Dispose();
        fenetre = veilleur = null;
    }
}
