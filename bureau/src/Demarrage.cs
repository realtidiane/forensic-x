using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace ForensicX;

public enum Etape { Docker, Services, Connexion }

/// <summary>Un démarrage qui ne peut pas continuer seul. <paramref name="arretee"/> : la plateforme a été
/// arrêtée exprès, la personne doit confirmer avant de la relancer. <paramref name="absente"/> : elle n'a jamais été
/// installée ici.</summary>
public sealed class Blocage(string titre, string conseil, string detail = "", bool arretee = false, bool absente = false,
    string? lien = null) : Exception(titre)
{
    public bool Absente { get; } = absente;
    /// <summary>La page à ouvrir dans le navigateur pour s'en sortir.</summary>
    public string? Lien { get; } = lien;
    public string Conseil { get; } = conseil;
    public string Detail { get; } = detail;
    public bool Arretee { get; } = arretee;
}

/// <summary>Amène la plateforme installée sur ce PC jusqu'à ce qu'elle réponde.</summary>
public sealed class Demarrage(Docker? docker, Uri adresse, string fichierRacine, Action<Etape, string> avancer)
{
    public TimeSpan LimiteMoteur { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan LimiteServices { get; set; } = TimeSpan.FromMinutes(6);
    /// <summary>Docker relance lui-même les conteneurs après un redémarrage. Ceux qui restent arrêtés
    /// au-delà de ce délai l'ont été exprès, par exemple pour changer de serveur.</summary>
    public TimeSpan Patience { get; set; } = TimeSpan.FromSeconds(20);
    public TimeSpan Pause { get; set; } = TimeSpan.FromSeconds(1);

    public async Task<Certificat> Lancer(bool relancer, CancellationToken arret)
    {
        // Le cas courant : tout tourne déjà, la fenêtre s'ouvre sans interroger Docker.
        if (LireRacine() is { } connue && await connue.Repond(adresse)) return connue;
        return await AttendreServices(await AttendreMoteur(arret), relancer, arret);
    }

    /// <summary>Lance Docker Desktop s'il est fermé, et attend qu'il réponde.</summary>
    public async Task<Docker> AttendreMoteur(CancellationToken arret)
    {
        if (docker == null)
            throw new Blocage("Docker Desktop n'est pas installé",
                "FORENSIC-X fonctionne dans Docker Desktop. Installez-le, ouvrez-le une fois, puis réessayez.",
                lien: "https://docs.docker.com/desktop/setup/install/windows-install/");
        avancer(Etape.Docker, "");
        if (await docker.MoteurPret(arret)) return docker;
        docker.LancerMoteur();
        var fin = DateTime.UtcNow + LimiteMoteur;
        while (!await docker.MoteurPret(arret))
        {
            if (DateTime.UtcNow > fin)
                throw new Blocage("Docker Desktop ne démarre pas",
                    "Ouvrez Docker Desktop : il affiche peut-être un message à valider. Puis réessayez.");
            await Task.Delay(Pause, arret);
        }
        return docker;
    }

    private async Task<Certificat> AttendreServices(Docker docker, bool relancer, CancellationToken arret)
    {
        avancer(Etape.Services, "");
        var fin = DateTime.UtcNow + LimiteServices;
        var arretDepuis = (DateTime?)null;
        var detail = "";
        Task<Resultat>? relance = null;
        while (true)
        {
            var conteneurs = await docker.Conteneurs(arret);
            var arretes = conteneurs.Where(c => c.Arrete).Select(c => c.Service).OrderBy(s => s).ToList();
            var enMarche = conteneurs.Count(c => c.Tourne);
            if (conteneurs.Count == 0)
                throw new Blocage("FORENSIC-X n'est pas installé sur ce PC",
                    "Docker fonctionne, mais la plateforme n'y est pas encore.", absente: true);

            avancer(enMarche == conteneurs.Count ? Etape.Connexion : Etape.Services, $"{enMarche} sur {conteneurs.Count}");
            if (conteneurs.FirstOrDefault(c => c.Service == "passerelle" && c.Tourne) is { } passerelle
                && await docker.CertificatPasserelle(passerelle.Id, arret) is { } pem)
            {
                var racine = Certificat.Lire(pem);
                if (await racine.Repond(adresse))
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(fichierRacine)!);
                    File.WriteAllText(fichierRacine, racine.Pem);
                    return racine;
                }
            }

            arretDepuis = arretes.Count == 0 ? null : arretDepuis ?? DateTime.UtcNow;
            if (relancer)
            {
                relancer = false;
                relance = docker.Demarrer(arret);
            }
            else if (relance is { IsCompleted: true })
            {
                var r = await relance;
                if (r.Code != 0) detail = r.Erreur;
                relance = null;
                arretDepuis = null;
            }
            else if (relance == null && arretDepuis + Patience < DateTime.UtcNow)
                throw detail == ""
                    ? new Blocage("FORENSIC-X est arrêté",
                        "Quelqu'un l'a arrêté, ou une opération est en cours : sauvegarde, restauration, changement de "
                        + "serveur. Si vous l'avez déplacé sur un autre serveur, ne le relancez pas ici.",
                        "Services arrêtés : " + string.Join(", ", arretes), arretee: true)
                    : new Blocage("FORENSIC-X n'a pas pu démarrer",
                        "Réessayez. Si cela recommence, transmettez le détail ci-dessous.", detail, arretee: true);

            if (DateTime.UtcNow > fin)
                throw new Blocage("FORENSIC-X met trop de temps à répondre",
                    "Le PC est peut-être très occupé. Attendez une minute, puis réessayez.",
                    $"Services en marche : {enMarche} sur {conteneurs.Count}. "
                    + (arretes.Count > 0 ? "Arrêtés : " + string.Join(", ", arretes) + ". " : "") + detail);
            await Task.Delay(Pause, arret);
        }
    }

    private Certificat? LireRacine()
    {
        try { return Certificat.Lire(File.ReadAllText(fichierRacine)); }
        catch (Exception e) when (e is IOException or FormatException or UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException) { return null; }
    }
}
