using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace ForensicX;

public enum EtapeInstallation { Preparation, Programmes, Services, Symboles, Compte }

public sealed class PremierCompte(string identifiant, string prenom, string nom, string courriel)
{
    public string Identifiant { get; } = identifiant;

    /// <summary>La première erreur, en clair, ou null.</summary>
    public string? Erreur =>
        !Regex.IsMatch(Identifiant, @"^[a-z0-9][a-z0-9._-]{2,39}\z")
            ? "L'identifiant a de 3 à 40 caractères : lettres minuscules sans accent, chiffres, point ou tiret."
        : new[] { prenom, nom }.Any(v => v.Trim() == "" || v[0] == '-' || v.Length > 80 || v.Any(char.IsControl)) ? "Donnez un prénom et un nom."
        : !Regex.IsMatch(courriel, @"^[^@\s-][^@\s]*@[^@\s]+\.[^@\s]+\z") ? "Vérifiez l'adresse de courriel." : null;

    public string Json => $"{{\"identifiant\":{Texte(Identifiant)},\"prenom\":{Texte(prenom.Trim())},"
        + $"\"nom\":{Texte(nom.Trim())},\"courriel\":{Texte(courriel)}}}";

    private static string Texte(string valeur) => "\"" + string.Concat(valeur.Select(c =>
        c is '"' or '\\' ? "\\" + c : c is < ' ' or > '~' ? $"\\u{(int)c:x4}" : c.ToString())) + "\"";
}

/// <summary>Installe la plateforme complète dans le Docker donné, dans un volume à elle. Reprend après une coupure.
/// Ne remplace jamais une clé ni une donnée.</summary>
public sealed class Installation(Docker docker, string projet, string volume, int port, string paquet, string donnees,
    Action<EtapeInstallation, string> avancer)
{
    private const string AttendCles = "cles";
    private readonly string outil = volume + "-outil";
    /// <summary>Le compte demandé, gardé tant que l'installation n'est pas finie.</summary>
    private readonly string enCours = Path.Combine(donnees, "installation-en-cours");

    /// <summary>Une installation a commencé ici sans finir.</summary>
    public bool Interrompue => File.Exists(enCours);

    /// <summary>Ouvre la plateforme. Si ses conteneurs ont été supprimés, ses données et ses clés sont encore là : elle est
    /// arrêtée, pas absente, et la relancer suffit.</summary>
    public async Task<Certificat> Ouvrir(Demarrage demarrage, bool relancer, CancellationToken arret)
    {
        try { return await demarrage.Lancer(relancer, arret); }
        catch (Blocage b) when (b.Absente && docker.Present)
        {
            if (await Volumes($"name=^{volume}$", arret) == "" || await Volumes($"label=com.docker.compose.project={projet}", arret) == "") throw;
            if (!relancer)
                throw new Blocage("FORENSIC-X est arrêté",
                    "Ses conteneurs ont été supprimés de Docker. Vos preuves, vos comptes et vos clés sont toujours là. Si vous "
                    + "l'avez déplacé sur un autre serveur, ne le relancez pas ici.", arretee: true);
        }
        Exiger(await (await Preparer("compose up -d --no-build --quiet-pull", arret, "-w {0}/forensic-x/deploiement --entrypoint docker"))
            .Lancer(600, arret), "FORENSIC-X n'a pas pu démarrer", "Réessayez. Si cela recommence, transmettez le détail ci-dessous.");
        return await demarrage.Lancer(false, arret);
    }

    /// <summary>Refuse un PC où l'installation échouerait ou se mêlerait à une plateforme existante.</summary>
    public async Task Verifier(CancellationToken arret)
    {
        if (Interrompue) return;
        await docker.VerifierWindows(arret);
        // Une plateforme installée depuis le dépôt a ses clés ailleurs : de nouvelles clés rendraient ses bases illisibles.
        var bases = !docker.Present ? "" : await Volumes($"label=com.docker.compose.project={projet}", arret);
        if (bases != "" && await Volumes($"name=^{volume}$", arret) == "")
            throw new Blocage("Des données de FORENSIC-X existent déjà",
                "Elles viennent d'une installation faite autrement. Relancez-la depuis son dossier d'origine : installer "
                + "ici une autre plateforme les rendrait illisibles.", bases);
        try
        {
            var ecoute = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true };
            ecoute.Start();
            ecoute.Stop();
        }
        catch (SocketException)
        {
            throw new Blocage($"Le port {port} est déjà pris",
                "Un autre programme de ce PC l'utilise, et FORENSIC-X en a besoin. Fermez-le, puis réessayez.");
        }
    }

    /// <summary>Ce qui manque à ce PC pour travailler à l'aise, en clair, ou une chaîne vide.</summary>
    public async Task<string> Reserves(CancellationToken arret)
    {
        // Docker donne la taille maximale de son disque, pas la place réelle : seul Windows la connaît.
        var libre = new DriveInfo(Path.GetPathRoot(donnees)!).AvailableFreeSpace >> 30;
        var memoire = await docker.Memoire(arret);
        return (libre < 30 ? $"Il reste {libre} Go sur ce disque. Prévoyez 30 Go, et la place de vos preuves. " : "")
            + (memoire is > 0 and < 7.5 ? $"FORENSIC-X disposera de {memoire:0.#} Go de mémoire sur ce PC. Il en faut 8 pour analyser." : "");
    }

    /// <summary>Vrai si le fichier ressemble à une copie des clés. L'outil la relit ensuite en entier.</summary>
    public static bool SontDesCles(string fichier)
    {
        var info = new FileInfo(fichier);
        return info.Exists && info.Length is >= 2048 and < 10_000_000 && Entiere(File.ReadAllBytes(fichier));
    }

    // Une archive tar finit par deux blocs de zéros, et la clé du coffre doit y être nommée.
    private static bool Entiere(byte[] copie) =>
        copie.Length >= 2048 && copie.Skip(copie.Length - 1024).All(o => o == 0)
        && Encoding.ASCII.GetString(copie).Contains("prive/cles/coffre.cle");

    /// <summary>Installe, ou reprend avec le compte donné la première fois. <paramref name="cles"/> : la copie des clés d'une ancienne
    /// installation, pour pouvoir y restaurer ses sauvegardes.</summary>
    /// <returns>L'identifiant du premier administrateur, son mot de passe provisoire, et pourquoi les tables de Windows
    /// manquent, ou une chaîne vide.</returns>
    public async Task<(string Identifiant, string MotDePasse, string SansTables)> Installer(PremierCompte? compte, bool symboles, string? cles, CancellationToken arret)
    {
        if (!Interrompue)
        {
            if (compte == null) throw new ArgumentNullException(nameof(compte));
            await Verifier(arret);
            File.WriteAllText(enCours, $"{compte.Identifiant}\n{compte.Json}\n{symboles}\n{(cles != null ? AttendCles : "")}");
        }
        var demande = File.ReadAllText(enCours).Split('\n');
        if (cles == null && demande.Length > 3 && demande[3] == AttendCles)
        {
            // Coupée avant la reprise des clés : continuer en créerait de nouvelles sans le dire.
            File.Delete(enCours);
            throw new Blocage("Les anciennes clés n'ont pas été reprises", "Réessayez, et choisissez de nouveau leur copie.");
        }
        avancer(EtapeInstallation.Preparation, "");
        await docker.Creer(arret);
        await docker.Attendre(TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(1), arret);
        // Un outil laissé par une coupure travaillerait en même temps que celui-ci.
        await docker.Commande($"rm -f {outil}").Lancer(60, arret);
        Exiger(await docker.Commande($"build -q -t {outil} \"{docker.Chemin(paquet)}\"").Lancer(1800, arret));
        Exiger(await docker.Commande($"volume create {volume}").Lancer(60, arret));
        await Garder(arret);
        if (cles != null) await ReprendreCles(cles, arret);
        await Outil("installer", "", EtapeInstallation.Programmes, 4 * 3600, arret);
        var sansTables = "";
        if (demande[2] == bool.TrueString)
            // Elles viennent d'un site extérieur et ne servent qu'à la mémoire : leur absence ne bloque pas le reste.
            try { await Outil("symboles", "", EtapeInstallation.Symboles, 4 * 3600, arret); }
            catch (Blocage b) { sansTables = b.Detail; }
        var sortie = await Outil("compte", demande[1], EtapeInstallation.Compte, 600, arret);
        return (demande[0], sortie.Split('\n').Last(l => l.StartsWith("provisoire:", StringComparison.Ordinal)).Substring(11).Trim(), sansTables);
    }

    /// <summary>Copie les clés hors de Docker, puis relit la copie. Finit l'installation.</summary>
    public async Task CopierCles(string fichier, CancellationToken arret)
    {
        const string conseil = "Choisissez un autre dossier, puis réessayez.";
        try
        {
            using (var vers = File.Create(fichier))
            {
                var copie = await Preparer("cles", arret);
                copie.Vers = vers;
                Exiger(await copie.Lancer(60, arret), "Les clés n'ont pas pu être copiées", conseil);
            }
            if (!Entiere(File.ReadAllBytes(fichier)))
                throw new Blocage("La copie des clés est incomplète", conseil);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new Blocage("Les clés n'ont pas pu être copiées", conseil, e.Message);
        }
        File.Delete(enCours);
    }

    /// <summary>Avant tout le reste. En cas de refus, rien n'est installé : la personne choisit un autre fichier.</summary>
    private async Task ReprendreCles(string fichier, CancellationToken arret)
    {
        try
        {
            var reprise = await Preparer("reprendre-cles", arret);
            using var lecture = File.OpenRead(fichier);
            reprise.Entree = lecture;
            Exiger(await reprise.Lancer(120, arret), "Les anciennes clés n'ont pas été reprises",
                "Rien n'est installé. Réessayez avec un autre fichier.");
        }
        catch (Exception e) when (e is Blocage or IOException or UnauthorizedAccessException)
        {
            File.Delete(enCours);
            throw e as Blocage ?? new Blocage("La copie des clés est illisible", "Rien n'est installé. Vérifiez le fichier, puis réessayez.", e.Message);
        }
        File.WriteAllLines(enCours, File.ReadAllLines(enCours).Take(3));
    }

    /// <summary>Les services montent des dossiers du volume, pas le volume : Docker le croirait inutilisé et le laisserait
    /// supprimer, preuves comprises. Ce conteneur, jamais lancé, le retient.</summary>
    private async Task Garder(CancellationToken arret)
    {
        var garde = volume + "-garde";
        if ((await docker.Commande($"container inspect {garde}").Lancer(60, arret)).Code != 0)
            Exiger(await docker.Commande($"create --name {garde} -v {volume}:/installation {outil}").Lancer(60, arret));
    }

    private async Task<string> Volumes(string filtre, CancellationToken arret) =>
        Exiger(await docker.Commande($"volume ls -q --filter {filtre}").Lancer(60, arret)).Sortie.Trim();

    private async Task<Commande> Preparer(string action, CancellationToken arret, string options = "")
    {
        // Le volume est monté au chemin qu'il a pour Docker, seul chemin que les services peuvent monter à leur tour.
        var chemin = Exiger(await docker.Commande($"volume inspect -f {{{{.Mountpoint}}}} {volume}").Lancer(60, arret)).Sortie.Trim();
        return docker.Commande($"run --rm -i --name {outil} -v /var/run/docker.sock:/var/run/docker.sock "
            + $"-v {volume}:{chemin} -e FORENSICX_BASE={chemin} {string.Format(options, chemin)} {outil} {action}");
    }

    private async Task<string> Outil(string action, string entree, EtapeInstallation etape, int secondes, CancellationToken arret)
    {
        avancer(etape, "");
        var commande = await Preparer(action, arret);
        commande.Entree = new MemoryStream(Encoding.UTF8.GetBytes(entree));
        commande.Ligne = l =>
        {
            if (l == "étape:services") avancer(etape = EtapeInstallation.Services, "");
            else if (l.StartsWith("détail:", StringComparison.Ordinal)) avancer(etape, l.Substring(7).Trim());
        };
        return Exiger(await commande.Lancer(secondes, arret)).Sortie;
    }

    private static Resultat Exiger(Resultat r, string titre = "L'installation s'est arrêtée",
        string conseil = "Réessayez : ce qui est fait n'est pas à refaire. Si l'arrêt se répète, vérifiez Internet, puis transmettez le "
            + "détail ci-dessous.") =>
        r.Code == 0 ? r : throw new Blocage(titre, conseil, r.Erreur == "" ? r.Sortie : r.Erreur);
}
