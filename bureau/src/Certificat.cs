using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace ForensicX;

/// <summary>Reconnaît la passerelle de FORENSIC-X à l'autorité qu'elle a créée, et à elle seule. Un autre
/// programme qui répondrait à la même adresse est refusé. Rien n'est ajouté aux certificats de Windows.</summary>
public sealed class Certificat(X509Certificate2 racine)
{
    public static Certificat Lire(string pem) => new(Decoder(pem));

    public static X509Certificate2 Decoder(string pem)
    {
        const string debut = "-----BEGIN CERTIFICATE-----", fin = "-----END CERTIFICATE-----";
        int a = pem.IndexOf(debut, StringComparison.Ordinal), b = pem.IndexOf(fin, StringComparison.Ordinal);
        if (a < 0 || b < a) throw new FormatException("Certificat illisible");
        return Decoder(Convert.FromBase64String(pem.Substring(a + debut.Length, b - a - debut.Length)));
    }

    public string Pem => "-----BEGIN CERTIFICATE-----\n"
        + Convert.ToBase64String(racine.RawData, Base64FormattingOptions.InsertLineBreaks) + "\n-----END CERTIFICATE-----\n";

    /// <summary>Vrai si le certificat remonte à notre autorité, avec des signatures et des dates valables.
    /// Le nom du serveur n'est pas vérifié ici : l'appelant refuse toute erreur de nom.</summary>
    public bool Signe(X509Certificate2 serveur, IEnumerable<X509Certificate2> intermediaires)
    {
        using var chaine = new X509Chain();
        chaine.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chaine.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        chaine.ChainPolicy.ExtraStore.Add(racine);
        foreach (var i in intermediaires) chaine.ChainPolicy.ExtraStore.Add(i);
        return chaine.Build(serveur)
            && chaine.ChainStatus.All(s => s.Status is X509ChainStatusFlags.NoError or X509ChainStatusFlags.UntrustedRoot)
            && chaine.ChainElements[chaine.ChainElements.Count - 1].Certificate.RawData.SequenceEqual(racine.RawData);
    }

    /// <summary>La plateforme et la page de connexion répondent toutes les deux.</summary>
    public async Task<bool> Repond(Uri adresse) =>
        await Demander(new Uri(adresse, "/api/sante"))
        && await Demander(new Uri(adresse, "/realms/forensicx/.well-known/openid-configuration"));

    private async Task<bool> Demander(Uri page)
    {
#pragma warning disable SYSLIB0014 // HttpClient de .NET Framework ne permet pas de vérifier le certificat par demande.
        var demande = WebRequest.CreateHttp(page);
#pragma warning restore SYSLIB0014
        demande.Proxy = null;
        demande.AllowAutoRedirect = false;
        demande.KeepAlive = false;
        demande.ServerCertificateValidationCallback = (_, certificat, chaine, erreurs) =>
            erreurs == SslPolicyErrors.RemoteCertificateChainErrors && certificat != null
            && Signe(Decoder(certificat.GetRawCertData()), chaine!.ChainPolicy.ExtraStore.Cast<X509Certificate2>()
                .Concat(chaine.ChainElements.Cast<X509ChainElement>().Select(e => e.Certificate)));
        try
        {
            var reponse = demande.GetResponseAsync();
            if (await Task.WhenAny(reponse, Task.Delay(5000)) != reponse)
            {
                demande.Abort();
                _ = reponse.ContinueWith(t => t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                return false;
            }
            using var r = (HttpWebResponse)await reponse;
            return r.StatusCode == HttpStatusCode.OK;
        }
        catch (Exception e) when (e is WebException or IOException) { return false; }
    }

    private static X509Certificate2 Decoder(byte[] der)
    {
#pragma warning disable SYSLIB0057 // X509CertificateLoader n'existe pas dans .NET Framework.
        return new X509Certificate2(der);
#pragma warning restore SYSLIB0057
    }
}
