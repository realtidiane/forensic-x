using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace ForensicX;

/// <summary>Docker Engine, ou Docker Desktop pour Linux. Sous Linux, un Docker muet a plusieurs causes : chacune a son
/// conseil.</summary>
public sealed class DockerLinux(string programme, string projet) : Docker(programme, projet)
{
    private Task<Resultat>? lancement;
    private bool verifie;

    public static new string Trouver() =>
        (Environment.GetEnvironmentVariable("PATH") + ":/usr/bin:/usr/local/bin").Split(':')
            .Where(Path.IsPathRooted).Select(d => Path.Combine(d, "docker")).FirstOrDefault(File.Exists)
        ?? throw new Blocage("Docker n'est pas installé",
            "FORENSIC-X fonctionne dans Docker. Dans un terminal, lancez la commande ci-dessous, puis réessayez.",
            "sudo apt install docker.io docker-compose-v2");

    public override (string Titre, string Conseil) Muet => ("Docker ne répond pas",
        "Son démarrage prend trop de temps. Attendez une minute, puis réessayez.");

    /// <summary>Démarre le service. Le bureau demande un mot de passe d'administrateur s'il en faut un.</summary>
    public override void LancerMoteur() =>
        lancement = new Commande("systemctl", File.Exists("/usr/lib/systemd/user/docker-desktop.service")
            ? "--user start docker-desktop" : "start docker").Lancer(300, CancellationToken.None);

    public override async Task<bool> MoteurPret(CancellationToken arret)
    {
        var r = await Executer("version --format {{.Server.Version}}", 15, arret);
        if (r.Code == 0)
        {
            await Verifier(arret);
            return true;
        }
        if (r.Erreur.Contains("permission denied"))
            throw new Blocage("Votre compte ne peut pas utiliser Docker",
                "Dans un terminal, lancez la commande ci-dessous, puis redémarrez l'ordinateur. Elle donne à votre compte "
                + "tous les droits sur ce PC, par Docker.",
                $"sudo usermod -aG docker {Environment.UserName}");
        if (lancement is { IsCompleted: true } && await lancement is { Code: not 0 } echec)
            throw new Blocage("Docker ne démarre pas",
                "Dans un terminal, lancez la commande ci-dessous, puis réessayez.",
                "sudo systemctl enable --now docker\n\n" + echec.Erreur);
        return false;
    }

    private async Task Verifier(CancellationToken arret)
    {
        if (verifie) return;
        // La plateforme parle à Docker par /var/run/docker.sock, qu'un Docker sans droits n'a pas.
        var r = await Executer("info --format {{.SecurityOptions}}", 60, arret);
        if (r.Sortie.Contains("name=rootless"))
            throw new Blocage("Ce Docker est en mode « rootless »",
                "FORENSIC-X ne sait pas encore s'y installer. Installez Docker Engine de la façon habituelle, puis réessayez.");
        verifie = true;
    }
}
