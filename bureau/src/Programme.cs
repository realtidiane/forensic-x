using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace ForensicX;

internal static class Programme
{
    public const string Nom = "FORENSIC-X";
    public static readonly Uri Adresse = new("https://localhost:8443");
    public static readonly string Donnees = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Nom);

    /// <summary>Le message par lequel un second lancement demande à la fenêtre ouverte de se montrer.</summary>
    public static readonly int Montrer = RegisterWindowMessage("FORENSIC-X.Montrer");

    [STAThread]
    private static void Main()
    {
        using var seule = new Mutex(true, @"Local\FORENSIC-X", out var premiere);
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
