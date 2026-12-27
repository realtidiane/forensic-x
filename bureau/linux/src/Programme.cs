using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace ForensicX;

/// <summary>Lancé par la fenêtre (principal.js), une fois par action :
/// <c>coeur DONNÉES demarrer|relancer|installer|copier-cles FICHIER|verifier-cles FICHIER</c>.
/// Écrit un état JSON par ligne, dans la forme qu'attend l'écran de démarrage.</summary>
internal static class Programme
{
#if ESSAI
    private const string Projet = "forensicx-bureau-essai", Volume = "forensicx-bureau-essai-installation";
    private static readonly Uri Adresse = new("https://localhost:18443");
#else
    private const string Projet = "forensicx", Volume = "forensicx-installation";
    private static readonly Uri Adresse = new("https://localhost:8443");
#endif
    private static string donnees = "";

    private static async Task<int> Main(string[] a)
    {
        // La copie des clés et le compte demandé ne sont lisibles que par la personne.
        umask(0b000_111_111);
        donnees = a[0];
        using var arret = new CancellationTokenSource();
        // La fenêtre se ferme : le docker en cours est arrêté avec elle.
        using var fin = PosixSignalRegistration.Create(PosixSignal.SIGTERM, s => { s.Cancel = true; arret.Cancel(); });
        try
        {
            switch (a[1])
            {
                case "demarrer" or "relancer": await Demarrer(a[1] == "relancer", arret.Token); break;
                case "installer": await Installer(arret.Token); break;
                case "copier-cles": await Installation().CopierCles(a[2], arret.Token); break;
                case "verifier-cles": return ForensicX.Installation.SontDesCles(a[2]) ? 0 : 1;
            }
            return 0;
        }
        catch (OperationCanceledException) { return 0; }
        catch (Blocage b)
        {
            Dire(new()
            {
                ["etat"] = "blocage", ["titre"] = b.Message, ["conseil"] = b.Conseil, ["detail"] = b.Detail,
                ["arretee"] = b.Arretee, ["lien"] = b.Lien,
            });
            return 3;
        }
        catch (Exception x)
        {
            Dire(new()
            {
                ["etat"] = "blocage", ["titre"] = "FORENSIC-X s'est arrêté en chemin",
                ["conseil"] = "Réessayez : ce qui est fait n'est pas à refaire. Si cela recommence, transmettez le détail ci-dessous.",
                ["detail"] = x.Message, ["arretee"] = false, ["lien"] = null,
            });
            return 3;
        }
    }

    private static Docker Docker() => new DockerLinux(DockerLinux.Trouver(), Projet);

    private static Installation Installation(Docker? docker = null) => new(docker ?? Docker(), Projet, Volume, Adresse.Port,
        Path.Combine(AppContext.BaseDirectory, "plateforme"), donnees, (e, detail) => DireEtape("installation", (int)e, detail));

    private static async Task Demarrer(bool relancer, CancellationToken arret)
    {
        var docker = Docker();
        var demarrage = new Demarrage(docker, Adresse, Path.Combine(donnees, "passerelle.crt"),
            (e, detail) => DireEtape("etape", (int)e, detail));
        var installation = Installation(docker);
        if (installation.Interrompue)
        {
            await demarrage.AttendreMoteur(arret);
            Proposer("", "", reprise: true);
            return;
        }
        try
        {
            var racine = await demarrage.Lancer(relancer, arret);
            Dire(new() { ["etat"] = "ouvrir", ["racine"] = racine.Pem });
        }
        catch (Blocage b) when (b.Absente)
        {
            await installation.Verifier(arret);
            Proposer(await installation.Reserves(arret), "", reprise: false);
        }
    }

    /// <summary>Les champs de l'écran et le fichier des anciennes clés arrivent par l'entrée standard.</summary>
    private static async Task Installer(CancellationToken arret)
    {
        var installation = Installation();
        var demande = JsonNode.Parse(await Console.In.ReadToEndAsync(arret))!;
        PremierCompte? compte = null;
        if (!installation.Interrompue)
        {
            string Lire(string nom) => ((string?)demande[nom] ?? "").Trim();
            compte = new PremierCompte(Lire("identifiant"), Lire("prenom"), Lire("nom"), Lire("courriel"));
            if (compte.Erreur is { } erreur)
            {
                Proposer("", erreur, reprise: false);
                return;
            }
        }
        var (identifiant, motDePasse, sansTables) = await installation.Installer(compte, (bool?)demande["symboles"] ?? false,
            compte == null ? null : (string?)demande["cles"], arret);
        Dire(new()
        {
            ["etat"] = "compte", ["identifiant"] = identifiant, ["motDePasse"] = motDePasse, ["erreur"] = "",
            ["sansTables"] = sansTables != "",
        });
    }

    private static void Proposer(string reserves, string erreur, bool reprise) => Dire(new()
    {
        ["etat"] = "installer", ["reserves"] = reserves, ["erreur"] = erreur, ["reprise"] = reprise, ["cles"] = "",
    });

    private static void DireEtape(string etat, int etape, string detail) =>
        Dire(new() { ["etat"] = etat, ["etape"] = etape, ["detail"] = detail });

    private static void Dire(JsonObject message) => Console.WriteLine(message.ToJsonString());

    [DllImport("libc")] private static extern uint umask(uint masque);
}
