using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using ForensicX;

const string Projet = "forensicx-bureau-essai";
var adresse = new Uri("https://localhost:18443");
var dossier = Directory.CreateTempSubdirectory("bureau-").FullName;
var fichier = Path.Combine(dossier, "racine.crt");
var echecs = 0;

void Verifier(string quoi, bool vrai)
{
    Console.WriteLine($"{(vrai ? "ok   " : "ÉCHEC")} {quoi}");
    if (!vrai) echecs++;
}

string Compose(string arguments)
{
    using var p = Process.Start(new ProcessStartInfo("docker", $"compose -f plateforme.yaml {arguments}") { RedirectStandardOutput = true })!;
    var sortie = p.StandardOutput.ReadToEnd();
    p.WaitForExit();
    if (p.ExitCode != 0) throw new InvalidOperationException("compose " + arguments);
    return sortie;
}

async Task<(Certificat?, Blocage?, List<Etape>)> Essayer(Docker? docker, bool relancer = false, string? racine = null, Uri? ou = null)
{
    var etapes = new List<Etape>();
    var demarrage = new Demarrage(docker, ou ?? adresse, racine ?? fichier, (e, _) => { if (etapes.LastOrDefault((Etape)(-1)) != e) etapes.Add(e); })
    {
        LimiteMoteur = TimeSpan.FromSeconds(4),
        LimiteServices = TimeSpan.FromSeconds(25),
        Patience = TimeSpan.FromSeconds(3),
        Pause = TimeSpan.FromMilliseconds(300),
    };
    try { return (await demarrage.Lancer(relancer, CancellationToken.None), null, etapes); }
    catch (Blocage b) { return (null, b, etapes); }
}

var vrai = new Docker("docker", Projet);
Compose("down -v");
try
{
    var (_, b, e) = await Essayer(null);
    Verifier("Docker absent : le dit", b?.Message == "Docker Desktop n'est pas installé");

    var muet = new FauxDocker(jamais: true);
    (_, b, _) = await Essayer(muet);
    Verifier("Docker ne démarre pas : lancé une seule fois, puis message", b?.Message == "Docker Desktop ne démarre pas" && muet.Lancements == 1);

    (_, b, _) = await Essayer(vrai);
    Verifier("aucun conteneur : pas installé", b?.Message == "FORENSIC-X n'est pas installé sur ce PC");

    Compose("up -d");
    var tardif = new FauxDocker(jamais: false);
    (var c, _, e) = await Essayer(tardif);
    Verifier("Docker fermé puis prêt : la plateforme s'ouvre", c != null && tardif.Lancements == 1);
    Verifier("étapes dans l'ordre", e.First() == Etape.Docker && e.Last() == Etape.Connexion);
    Verifier("certificat gardé", File.ReadAllText(fichier) == c!.Pem);

    (c, _, e) = await Essayer(null);
    Verifier("déjà en marche : ouverture directe, sans Docker", c != null && e.Count == 0);

    var autre = AutoriteEtServeur("localhost", DateTimeOffset.UtcNow.AddDays(1));
    File.WriteAllText(fichier, autre.racine.ExportCertificatePem());
    (c, _, _) = await Essayer(vrai);
    Verifier("autorité changée : relue dans Docker", c != null && File.ReadAllText(fichier) == c.Pem);
    File.WriteAllText(fichier, "abîmé");
    (c, _, _) = await Essayer(vrai);
    Verifier("fichier du certificat abîmé : refait", c != null);

    Compose("stop");
    (_, b, _) = await Essayer(vrai);
    Verifier("arrêtée exprès : pas relancée sans accord", b is { Arretee: true } && !(await vrai.Conteneurs(default)).Any(x => x.Tourne));
    (c, _, _) = await Essayer(vrai, relancer: true);
    Verifier("relancée après accord", c != null);

    Compose("stop comptes");
    (c, _, _) = await Essayer(vrai);
    Verifier("un service arrêté mais la plateforme répond : s'ouvre", c != null);

    // Un imposteur prend le port pendant que la vraie passerelle est arrêtée.
    Compose("stop");
    using (var faux = new Imposteur(18443, autre.serveur))
    {
        (_, b, _) = await Essayer(vrai);
        Verifier("un imposteur sur le port est refusé", b is { Arretee: true } && faux.Demandes > 0);
        (_, b, _) = await Essayer(vrai, relancer: true);
        Verifier("port pris : message avec le détail de Docker", b?.Message == "FORENSIC-X n'a pas pu démarrer" && b.Detail.Contains("18443"));
    }

    // La vérification du certificat, seule.
    var a = Certificat.Lire(autre.racine.ExportCertificatePem());
    Verifier("certificat de la bonne autorité accepté", a.Signe(autre.serveur, []));
    var ailleurs = AutoriteEtServeur("localhost", DateTimeOffset.UtcNow.AddDays(1));
    Verifier("même nom, autre autorité : refusé", !a.Signe(ailleurs.serveur, [ailleurs.racine]));
    var vieux = AutoriteEtServeur("localhost", DateTimeOffset.UtcNow.AddMinutes(-5));
    Verifier("certificat périmé : refusé", !Certificat.Lire(vieux.racine.ExportCertificatePem()).Signe(vieux.serveur, []));
    var nom = AutoriteEtServeur("ailleurs.exemple", DateTimeOffset.UtcNow.AddDays(1));
    using (new Imposteur(18444, nom.serveur))
        Verifier("bonne autorité, mauvais nom : refusé",
            !await Certificat.Lire(nom.racine.ExportCertificatePem()).Repond(new Uri("https://localhost:18444")));
    using (new Imposteur(18444, autre.serveur))
        Verifier("bonne autorité, bon nom : accepté", await a.Repond(new Uri("https://localhost:18444")));
}
finally
{
    Compose("down -v");
    Directory.Delete(dossier, true);
}
Console.WriteLine(echecs == 0 ? "Tout est réussi." : $"{echecs} échec(s).");
return echecs == 0 ? 0 : 1;

static (X509Certificate2 racine, X509Certificate2 serveur) AutoriteEtServeur(string nom, DateTimeOffset fin)
{
    var debut = DateTimeOffset.UtcNow.AddDays(-2);
    using var cleRacine = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var r = new CertificateRequest("CN=Autorite d'essai", cleRacine, HashAlgorithmName.SHA256);
    r.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    var racine = r.CreateSelfSigned(debut, debut.AddYears(1));
    using var cle = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var s = new CertificateRequest("CN=" + nom, cle, HashAlgorithmName.SHA256);
    var noms = new SubjectAlternativeNameBuilder();
    noms.AddDnsName(nom);
    s.CertificateExtensions.Add(noms.Build());
    using var signe = s.Create(racine, debut, fin, RandomNumberGenerator.GetBytes(8));
    using var avecCle = signe.CopyWithPrivateKey(cle);
    return (racine, X509CertificateLoader.LoadPkcs12(avecCle.Export(X509ContentType.Pkcs12), null));
}

/// <summary>Le vrai Docker, dont le moteur paraît fermé jusqu'au lancement, ou toujours.</summary>
sealed class FauxDocker(bool jamais) : Docker("docker", "forensicx-bureau-essai")
{
    public int Lancements;
    public override void LancerMoteur() => Lancements++;
    protected override Task<Resultat> Executer(string arguments, int secondes, CancellationToken arret) =>
        arguments.StartsWith("version") && (jamais || Lancements == 0)
            ? Task.FromResult(new Resultat(1, "", "fermé"))
            : base.Executer(arguments, secondes, arret);
}

/// <summary>Un serveur qui répond 200 à tout, avec le certificat donné.</summary>
sealed class Imposteur : IDisposable
{
    private readonly TcpListener ecoute;
    public int Demandes;
    public Imposteur(int port, X509Certificate2 certificat)
    {
        ecoute = new TcpListener(IPAddress.Loopback, port);
        ecoute.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await ecoute.AcceptTcpClientAsync();
                Demandes++;
                try
                {
                    using var tls = new SslStream(client.GetStream());
                    await tls.AuthenticateAsServerAsync(certificat);
                    _ = await tls.ReadAsync(new byte[4096]);
                    await tls.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray());
                }
                catch (Exception e) when (e is IOException or AuthenticationException) { }
            }
        });
    }
    public void Dispose() => ecoute.Stop();
}
