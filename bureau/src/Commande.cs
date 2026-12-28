using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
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

/// <summary>Un programme lancé sans fenêtre, avec une durée limite.</summary>
public sealed class Commande(string programme, string arguments)
{
    /// <summary>Lu puis envoyé à l'entrée du programme.</summary>
    public Stream? Entree { get; set; }
    /// <summary>Reçoit la sortie telle quelle, à la place de <see cref="Resultat.Sortie"/>.</summary>
    public Stream? Vers { get; set; }
    /// <summary>Appelée à chaque ligne de sortie.</summary>
    public Action<string>? Ligne { get; set; }

    public static ProcessStartInfo Preparer(string programme, string arguments) => new(programme, arguments)
    {
        UseShellExecute = false,
        CreateNoWindow = true,
        // Un compose.yaml du dossier courant serait lu à la place du projet installé.
        WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory,
        // Sans cela, les messages propres à wsl.exe sont en UTF-16.
        Environment = { ["WSL_UTF8"] = "1" },
    };

    public async Task<Resultat> Lancer(int secondes, CancellationToken arret)
    {
        var lancement = Preparer(programme, arguments);
        lancement.RedirectStandardInput = lancement.RedirectStandardOutput = lancement.RedirectStandardError = true;
        lancement.StandardOutputEncoding = lancement.StandardErrorEncoding = Encoding.UTF8;
        using var p = new Process { StartInfo = lancement, EnableRaisingEvents = true };
        var fini = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        p.Exited += (_, _) => fini.TrySetResult(true);
        p.Start();
        var sortie = Lire(p.StandardOutput);
        var erreur = p.StandardError.ReadToEndAsync();
        var envoi = Envoyer(p.StandardInput);
        using var limite = CancellationTokenSource.CreateLinkedTokenSource(arret);
        limite.CancelAfter(TimeSpan.FromSeconds(secondes));
        using (limite.Token.Register(() => fini.TrySetResult(false)))
        {
            if (!await fini.Task)
            {
                try { p.Kill(); } catch (InvalidOperationException) { /* fini entre-temps */ }
                arret.ThrowIfCancellationRequested();
                return new Resultat(-1, "", $"{Path.GetFileNameWithoutExtension(programme)} : pas de réponse en {secondes} s");
            }
        }
        await envoi;
        return new Resultat(p.ExitCode, await sortie, (await erreur).Trim());
    }

    private async Task Envoyer(StreamWriter entree)
    {
        try
        {
            if (Entree != null) await Entree.CopyToAsync(entree.BaseStream);
            entree.Close();
        }
        catch (IOException) { /* le programme s'est arrêté sans tout lire : son code le dira */ }
    }

    private async Task<string> Lire(StreamReader sortie)
    {
        if (Vers != null)
        {
            await sortie.BaseStream.CopyToAsync(Vers);
            return "";
        }
        if (Ligne == null) return await sortie.ReadToEndAsync();
        var lignes = new List<string>();
        while (await sortie.ReadLineAsync() is { } ligne)
        {
            lignes.Add(ligne);
            Ligne(ligne);
        }
        return string.Join("\n", lignes);
    }
}
