using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ForensicX;

public sealed class Resultat(int code, string sortie, string erreur)
{
    public int Code { get; } = code;
    public string Sortie { get; } = sortie;
    public string Erreur { get; } = erreur;
}

public sealed class Conteneur(string id, string service, string etat)
{
    public string Id { get; } = id;
    public string Service { get; } = service;
    public string Etat { get; } = etat;
    public bool Tourne => Etat == "running";
    /// <summary>« restarting » n'en fait pas partie : Docker s'en occupe déjà.</summary>
    public bool Arrete => Etat is "exited" or "created" or "dead";
}

/// <summary>Les seules commandes Docker de l'application. Aucune ne crée, ne construit ni ne supprime.</summary>
public class Docker(string programme, string projet)
{
    /// <summary>Le docker.exe de Docker Desktop, ou null s'il n'est pas installé.</summary>
    public static string? Trouver() => new[]
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Docker", "Docker"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "DockerDesktop"),
    }.Select(d => Path.Combine(d, "resources", "bin", "docker.exe")).FirstOrDefault(File.Exists);

    /// <summary>Ouvre Docker Desktop. S'il est déjà ouvert, ne fait rien : une seconde ouverture montrerait
    /// sa fenêtre.</summary>
    public virtual void LancerMoteur()
    {
        if (Process.GetProcessesByName("Docker Desktop").Length > 0) return;
        var racine = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(programme)!, "..", ".."));
        using var _ = Process.Start(new ProcessStartInfo(Path.Combine(racine, "Docker Desktop.exe")) { UseShellExecute = true });
    }

    public async Task<bool> MoteurPret(CancellationToken arret) =>
        (await Executer("version --format {{.Server.Version}}", 15, arret)).Code == 0;

    public async Task<List<Conteneur>> Conteneurs(CancellationToken arret)
    {
        var r = await Executer(
            $"ps -a --no-trunc --filter label=com.docker.compose.project={projet} "
            + "--filter label=com.docker.compose.oneoff=False "
            + "--format \"{{.ID}}|{{.State}}|{{.Label \\\"com.docker.compose.service\\\"}}\"", 30, arret);
        if (r.Code != 0) throw new IOException(r.Erreur);
        return r.Sortie.Split(['\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim().Split('|')).Where(c => c.Length == 3)
            .Select(c => new Conteneur(c[0], c[2], c[1])).ToList();
    }

    /// <summary>Remet en marche les conteneurs existants, dans l'ordre prévu par la plateforme.</summary>
    public Task<Resultat> Demarrer(CancellationToken arret) => Executer($"compose -p {projet} start", 300, arret);

    /// <summary>Le certificat public de l'autorité créée par la passerelle. Sa clé n'est jamais lue.</summary>
    public async Task<string?> CertificatPasserelle(string conteneur, CancellationToken arret)
    {
        var r = await Executer($"exec {conteneur} cat /data/caddy/pki/authorities/local/root.crt", 15, arret);
        return r.Code == 0 ? r.Sortie : null;
    }

    protected virtual async Task<Resultat> Executer(string arguments, int secondes, CancellationToken arret)
    {
        using var p = new Process
        {
            StartInfo = new ProcessStartInfo(programme, arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
                // Un compose.yaml du dossier courant serait lu à la place du projet installé.
                WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory,
            },
            EnableRaisingEvents = true,
        };
        var fini = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        p.Exited += (_, _) => fini.TrySetResult(true);
        p.Start();
        var sortie = p.StandardOutput.ReadToEndAsync();
        var erreur = p.StandardError.ReadToEndAsync();
        using var limite = CancellationTokenSource.CreateLinkedTokenSource(arret);
        limite.CancelAfter(TimeSpan.FromSeconds(secondes));
        using (limite.Token.Register(() => fini.TrySetResult(false)))
        {
            if (!await fini.Task)
            {
                try { p.Kill(); } catch (InvalidOperationException) { /* fini entre-temps */ }
                arret.ThrowIfCancellationRequested();
                return new Resultat(-1, "", $"docker {arguments.Split(' ')[0]} : pas de réponse en {secondes} s");
            }
        }
        return new Resultat(p.ExitCode, await sortie, (await erreur).Trim());
    }
}
