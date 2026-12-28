using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace ForensicX;

internal static class Programme
{
#if ESSAI
    // Une version à part, pour essayer l'installation sans toucher à la plateforme du PC (README.md, « Essais »).
    public const string Nom = "FORENSIC-X-essai", Linux = Nom, Projet = "forensicx-bureau-essai", Volume = "forensicx-bureau-essai-installation";
    public static readonly Uri Adresse = new("https://localhost:18443");
#else
    public const string Nom = "FORENSIC-X", Linux = Nom, Projet = "forensicx", Volume = "forensicx-installation";
    public static readonly Uri Adresse = new("https://localhost:8443");
#endif
    public static readonly string Donnees = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Nom);

    /// <summary>Le message par lequel un second lancement demande à la fenêtre ouverte de se montrer.</summary>
    public static readonly int Montrer = RegisterWindowMessage(Nom + ".Montrer");

    /// <summary>Le moteur de l'application s'il existe déjà, sinon Docker Desktop s'il est installé. « --integre » demande
    /// le premier même sur un PC qui a Docker Desktop.</summary>
    public static Docker Moteur() => !LinuxCree() && !Environment.GetCommandLineArgs().Contains("--integre") && Docker.Trouver() is { } docker
        ? new Docker(docker, Projet)
        : new MoteurIntegre(Wsl, Linux, Projet, Volume + "-outil", Adresse.Port,
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "moteur", "systeme.tar.gz"), Path.Combine(Donnees, "linux"),
            LinuxCree, () => GetPhysicallyInstalledSystemMemory(out var ko) ? ko / 1048576.0 : 0);

    public static string Wsl => Path.Combine(Environment.SystemDirectory, "wsl.exe");

    private static bool LinuxCree()
    {
        using var tous = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss");
        return tous != null && tous.GetSubKeyNames().Any(n =>
        {
            using var un = tous.OpenSubKey(n);
            return un?.GetValue("DistributionName") as string == Linux && un.GetValue("State") is 1;
        });
    }

    [STAThread]
    private static void Main()
    {
        using var seule = new Mutex(true, @"Local\" + Nom, out var premiere);
        if (!premiere)
        {
            AllowSetForegroundWindow(-1);
            PostMessage((IntPtr)0xffff, Montrer, IntPtr.Zero, IntPtr.Zero);
            return;
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.ThreadException += (_, e) => Dire(e.Exception.Message);
        Directory.CreateDirectory(Donnees);
        Application.Run(new Fenetre());
    }

    public static void Dire(string texte) =>
        MessageBox.Show(texte, Nom, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    [DllImport("kernel32.dll")] private static extern bool GetPhysicallyInstalledSystemMemory(out long ko);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int RegisterWindowMessage(string nom);
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr fenetre, int message, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] private static extern bool AllowSetForegroundWindow(int processus);
}
