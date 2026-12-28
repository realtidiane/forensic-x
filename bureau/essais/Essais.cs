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

const string Projet = "forensicx-bureau-essai", Volume = Projet + "-installation";
var adresse = new Uri("https://localhost:18443");
var dossier = Directory.CreateTempSubdirectory("bureau-").FullName;
var fichier = Path.Combine(dossier, "racine.crt");
var echecs = 0;
var linux = Environment.GetEnvironmentVariable("FAUX_WSL"); // le moteur intégré, à la place de Docker (README.md)
MoteurIntegre Integre() => new(Path.GetFullPath("wsl-faux"), "essai", Projet, Volume + "-outil", adresse.Port,
    Path.Combine(args[0], "..", "moteur", "systeme.tar.gz"), linux!, () => Directory.Exists(linux), () => 8);

void Verifier(string quoi, bool vrai)
{
    Console.WriteLine($"{(vrai ? "ok   " : "ÉCHEC")} {quoi}");
    if (!vrai) echecs++;
}

string Compose(string arguments)
{
    using var p = Process.Start(new ProcessStartInfo("docker", $"compose -f plateforme/deploiement/compose.yaml {arguments}") { RedirectStandardOutput = true })!;
    var sortie = p.StandardOutput.ReadToEnd();
    p.WaitForExit();
    if (p.ExitCode != 0) throw new InvalidOperationException("compose " + arguments);
    return sortie;
}

async Task<(Certificat?, Blocage?, List<Etape>)> Essayer(Docker docker, bool relancer = false, string? racine = null, Uri? ou = null, int attente = 4)
{
    var etapes = new List<Etape>();
    var demarrage = new Demarrage(docker, ou ?? adresse, racine ?? fichier, (e, _) => { if (etapes.LastOrDefault((Etape)(-1)) != e) etapes.Add(e); })
    {
        LimiteMoteur = TimeSpan.FromSeconds(attente),
        LimiteServices = TimeSpan.FromSeconds(25),
        Patience = TimeSpan.FromSeconds(3),
        Pause = TimeSpan.FromMilliseconds(300),
    };
    try { return (await demarrage.Lancer(relancer, CancellationToken.None), null, etapes); }
    catch (Blocage b) { return (null, b, etapes); }
}

var vrai = linux == null ? new Docker("docker", Projet) : Integre();
if (linux != null) await EssayerMoteur((MoteurIntegre)vrai);
Nettoyer();
try
{
    var muet = new FauxDocker(jamais: true);
    var (_, b, e) = await Essayer(muet);
    Verifier("Docker ne démarre pas : lancé une seule fois, puis message", b?.Message == "Docker Desktop ne démarre pas" && muet.Lancements == 1);

    (_, b, _) = await Essayer(vrai);
    Verifier("aucun conteneur : pas installé", b?.Message == "FORENSIC-X n'est pas installé sur ce PC");

    Compose("up -d");
    var tardif = new FauxDocker(jamais: false);
    (var c, _, e) = await Essayer(tardif);
    Verifier("Docker fermé puis prêt : la plateforme s'ouvre", c != null && tardif.Lancements == 1);
    Verifier("étapes dans l'ordre", e.First() == Etape.Moteur && e.Last() == Etape.Connexion);
    Verifier("certificat gardé", File.ReadAllText(fichier) == c!.Pem);

    (c, _, e) = await Essayer(muet);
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

    await EssayerInstallation();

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
    Nettoyer();
    Directory.Delete(dossier, true);
}
Console.WriteLine(echecs == 0 ? "Tout est réussi." : $"{echecs} échec(s).");
return echecs == 0 ? 0 : 1;

void Lancer(string arguments) => new Commande("docker", arguments).Lancer(120, CancellationToken.None).GetAwaiter().GetResult();

void Nettoyer()
{
    Compose("down -v");
    Lancer($"rm -f {Volume}-garde {Volume}-outil");
    Lancer($"volume rm {Volume}");
}

/// Le moteur intégré, depuis un PC qui n'a rien.
async Task EssayerMoteur(MoteurIntegre moteur)
{
    Verifier("pas de Linux : pas installé, sans rien lancer", (await Essayer(moteur)) is (null, { Absente: true }, { Count: 0 }));
    Environment.SetEnvironmentVariable("FAUX_WSL_ABSENT", "oui");
    try { await moteur.VerifierWindows(default); Verifier("WSL absent", false); }
    catch (Blocage b) { Verifier("WSL absent : propose de préparer Windows", b.Windows); }
    Environment.SetEnvironmentVariable("FAUX_WSL_ABSENT", null);
    Verifier("mémoire : la moitié du PC", await moteur.Memoire(default) == 4);
    Verifier("chemin de Windows", moteur.Chemin(@"C:\Users\Awa Diop\x") == "/mnt/c/Users/Awa Diop/x");

    // Par le Docker d'ici : pour la fenêtre, un moteur que le veilleur est en train d'examiner n'est pas encore prêt.
    async Task<bool> Pret() => await new Docker("docker", Projet).MoteurPret(default);
    async Task<bool> Eteint(int secondes)
    {
        for (var i = 0; i < secondes; i++) { if (!await Pret()) return true; await Task.Delay(1000); }
        return false;
    }
    await moteur.Creer(default);
    await moteur.Attendre(TimeSpan.FromSeconds(60), TimeSpan.FromMilliseconds(300), default);
    Verifier("Linux créé, moteur prêt", await Pret());
    await moteur.Creer(default);
    Compose("up -d");
    Verifier("fenêtre ouverte : reste en marche", !await Eteint(8));
    moteur.Dispose();
    Verifier("fenêtre fermée, rien en cours : s'arrête", await Eteint(30));
    using (var autre = Integre())
    {
        var (c, _, _) = await Essayer(autre, attente: 60);
        Verifier("rouverte : ce qui tournait repart seul", c != null);
        using var navigateur = new TcpClient("localhost", 18443);
        autre.Dispose();
        Verifier("un navigateur est ouvert : reste en marche", !await Eteint(8));
        navigateur.Close();
        Verifier("navigateur fermé : s'arrête", await Eteint(40));
    }
    using (var autre = Integre())
    {
        await autre.Attendre(TimeSpan.FromSeconds(60), TimeSpan.FromMilliseconds(300), default);
        Compose("stop");
        autre.Dispose();
        Verifier("arrêtée exprès, fenêtre fermée : le moteur s'arrête", await Eteint(30));
    }
    await moteur.Attendre(TimeSpan.FromSeconds(60), TimeSpan.FromMilliseconds(300), default);
    var (_, arretee, _) = await Essayer(moteur);
    Verifier("arrêtée exprès : pas relancée avec le moteur", arretee is { Arretee: true });
    var garde = await new Commande(Path.GetFullPath("wsl-faux"), "-d essai -u root --cd / --exec sha256sum /usr/local/bin/forensicx-moteur").Lancer(20, default);
    Verifier("le script du moteur est celui de l'application", garde.Sortie.StartsWith(
        Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(Path.Combine(args[0], "..", "moteur", "forensicx-moteur"))))));
}

async Task EssayerInstallation()
{
    var donnees = Path.Combine(dossier, "donnees");
    Directory.CreateDirectory(donnees);
    var paquet = args.Length > 0 ? args[0] : throw new ArgumentException("Donnez le dossier de l'installeur d'essai (README.md).");
    var vues = new List<EtapeInstallation>();
    Installation Nouvelle(Docker d) => new(d, Projet, Volume, adresse.Port, paquet, donnees,
        (e, _) => { if (vues.LastOrDefault((EtapeInstallation)(-1)) != e) vues.Add(e); });
    async Task<Blocage?> Refus(Func<Task> action)
    {
        try { await action(); return null; } catch (Blocage b) { return b; }
    }
    Task<Certificat> Rouvrir(bool relancer) => Nouvelle(vrai).Ouvrir(
        new Demarrage(vrai, adresse, Path.Combine(dossier, "rouverte.crt"), (_, _) => { }), relancer, default);
    var compte = new PremierCompte("awa.admin", "Awa \"É\"", "N'Diaye $HOME", "awa@exemple.sn");
    Verifier("compte valable accepté", compte.Erreur == null);
    foreach (var (i, p, c) in new[] { ("Awa", "A", "a@b.sn"), ("-awa", "A", "a@b.sn"), ("awa\n", "A", "a@b.sn"), ("awa", " ", "a@b.sn"),
        ("awa", "--x", "a@b.sn"), ("awa", "A", "a@b"), ("awa", "A", "-a@b.sn") })
        Verifier($"compte refusé : {i.Trim()} {p} {c}", new PremierCompte(i, p, "N", c).Erreur != null);

    Compose("down");
    var b = await Refus(() => Nouvelle(vrai).Installer(compte, false, null, default));
    Verifier("bases d'une autre installation : refuse, sans rien écrire",
        b?.Message == "Des données de FORENSIC-X existent déjà" && !Nouvelle(vrai).Interrompue);
    Nettoyer();
    using (new Imposteur(18443, autre()))
        Verifier("port pris : le dit avant de commencer",
            (await Refus(() => Nouvelle(vrai).Verifier(default)))?.Message == "Le port 18443 est déjà pris");

    // Coupure au milieu : l'outil est arrêté pendant la construction.
    using (var coupure = new CancellationTokenSource())
    {
        var installation = new Installation(vrai, Projet, Volume, adresse.Port, paquet, donnees,
            (e, _) => { if (e == EtapeInstallation.Programmes) coupure.CancelAfter(700); });
        try { await installation.Installer(compte, true, null, coupure.Token); Verifier("coupure", false); }
        catch (OperationCanceledException) { Verifier("coupée : l'installation reste à reprendre", installation.Interrompue); }
    }
    vues.Clear();
    var (identifiant, motDePasse, sansTables) = await Nouvelle(vrai).Installer(null, false, null, default);
    Verifier("reprise sans rien redemander", identifiant == "awa.admin" && motDePasse == "PREMIER");
    Verifier("étapes dans l'ordre", vues.SequenceEqual([EtapeInstallation.Preparation, EtapeInstallation.Programmes, EtapeInstallation.Services, EtapeInstallation.Symboles, EtapeInstallation.Compte]));
    Verifier("tables de Windows impossibles : le reste est installé, et c'est dit", sansTables != "");
    var (racine, _, _) = await Essayer(vrai);
    Verifier("la plateforme installée répond", racine != null);
    var cles = Path.Combine(dossier, "cles.tar");
    Verifier("clés : dossier impossible, le dit", await Refus(() => Nouvelle(vrai).CopierCles("/absent/cles.tar", default)) != null && Nouvelle(vrai).Interrompue);

    (_, motDePasse, _) = await Nouvelle(vrai).Installer(null, false, null, default);
    Verifier("fermée avant la copie des clés : reprend avec un nouveau mot de passe", motDePasse == "SECOND");
    await Nouvelle(vrai).CopierCles(cles, default);
    var premieres = File.ReadAllBytes(cles);
    Verifier("clés copiées : installation finie", premieres.Length > 2048 && !Nouvelle(vrai).Interrompue);

    Compose("down");
    await Nouvelle(vrai).Installer(compte, false, null, default);
    await Nouvelle(vrai).CopierCles(cles, default);
    Verifier("conteneurs supprimés : réinstalle avec les mêmes clés", File.ReadAllBytes(cles).SequenceEqual(premieres));
    Compose("down");
    b = await Refus(() => Rouvrir(false));
    Verifier("conteneurs supprimés : arrêtée, pas à installer", b is { Arretee: true, Absente: false });
    await Rouvrir(true);
    await Nouvelle(vrai).CopierCles(cles, default);
    Verifier("conteneurs supprimés : relancée avec les mêmes clés", File.ReadAllBytes(cles).SequenceEqual(premieres));
    // Un PC neuf qui reprend les clés de l'ancien.
    Nettoyer();
    var abimee = Path.Combine(dossier, "abimee.tar");
    var octets = File.ReadAllBytes(cles);
    octets[600] ^= 0xff;
    File.WriteAllBytes(abimee, octets);
    b = await Refus(() => Nouvelle(vrai).Installer(compte, false, abimee, default));
    Verifier("copie des clés abîmée : refusée, rien à reprendre", b != null && !Nouvelle(vrai).Interrompue);
    b = await Refus(() => Nouvelle(vrai).Installer(compte, false, Path.Combine(dossier, "absente.tar"), default));
    Verifier("copie des clés absente : refusée", b?.Message == "La copie des clés est illisible" && !Nouvelle(vrai).Interrompue);
    Verifier("reconnaît une copie des clés", Installation.SontDesCles(cles) && !Installation.SontDesCles(Path.Combine(paquet, "outil.py")));
    await Nouvelle(vrai).Installer(compte, false, cles, default);
    var reprises = Path.Combine(dossier, "reprises.tar");
    await Nouvelle(vrai).CopierCles(reprises, default);
    Verifier("clés de l'ancien PC reprises", Cle(reprises).SequenceEqual(Cle(cles)));
    var retenu = await new Commande("docker", $"volume rm {Volume}").Lancer(30, default);
    Verifier("Docker refuse de supprimer les preuves", retenu.Code != 0);
    byte[] Cle(string archive)
    {
        using var tar = new System.Formats.Tar.TarReader(File.OpenRead(archive));
        while (tar.GetNextEntry() is { } e)
            if (e.Name == "prive/cles/coffre.cle") { var c = new byte[32]; e.DataStream!.ReadExactly(c); return c; }
        return [];
    }
    X509Certificate2 autre() => AutoriteEtServeur("localhost", DateTimeOffset.UtcNow.AddDays(1)).serveur;
}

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
