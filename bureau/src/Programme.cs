using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace ForensicX;

internal static class Programme
{
#if ESSAI
    // Une version à part, pour essayer l'installation sans toucher à la plateforme du PC (README.md, « Essais »).
    public const string Nom = "FORENSIC-X-essai", Projet = "forensicx-bureau-essai", Volume = "forensicx-bureau-essai-installation";
    public static readonly Uri Adresse = new("https://localhost:18443");
#else
    public const string Nom = "FORENSIC-X", Projet = "forensicx", Volume = "forensicx-installation";
    public static readonly Uri Adresse = new("https://localhost:8443");
#endif
    public static readonly string Donnees = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Nom);

    /// <summary>Le message par lequel un second lancement demande à la fenêtre ouverte de se montrer.</summary>
    public static readonly int Montrer = RegisterWindowMessage(Nom + ".Montrer");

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

    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int RegisterWindowMessage(string nom);
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr fenetre, int message, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] private static extern bool AllowSetForegroundWindow(int processus);
}
