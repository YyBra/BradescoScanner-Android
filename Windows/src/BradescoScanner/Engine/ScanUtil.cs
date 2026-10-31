using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

internal static class ScanUtil
{
    public static Evidence Info(string category, string title, string detail, string source = "", string path = "") =>
        new(category, FindingLevel.Info, title, detail, DateTimeOffset.Now, source, path);
    public static Evidence Review(string category, string title, string detail, string source = "", string path = "") =>
        new(category, FindingLevel.Review, title, detail, DateTimeOffset.Now, source, path);

    public static async Task<string> CommandAsync(string executable, string arguments, int timeoutMs, CancellationToken ct)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(executable, arguments)
            {
                CreateNoWindow = true, UseShellExecute = false,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8
            }
        };
        if (!process.Start()) return "Nao foi possivel iniciar: " + executable;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(timeoutMs);
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            var value = await output;
            var error = await stderr;
            if (value.Length > 60000) value = value[..60000] + "\n[truncado]";
            return value + (string.IsNullOrWhiteSpace(error) ? "" : "\n" + error[..Math.Min(2000, error.Length)]);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(true); } catch { }
            ct.ThrowIfCancellationRequested();
            return "Comando expirou ou nao respondeu.";
        }
    }
    public static IEnumerable<string> Discover(string root, int limit, int depth, CancellationToken ct)
    {
        if (!Directory.Exists(root)) yield break;
        var q = new Queue<(string Dir,int Depth)>();
        q.Enqueue((root, 0)); var count = 0;
        while (q.Count > 0 && count < limit)
        {
            ct.ThrowIfCancellationRequested();
            var (folder, d) = q.Dequeue();
            string[] entries;
            try { entries = Directory.GetFileSystemEntries(folder); } catch { continue; }
            foreach (var entry in entries)
            {
                if (++count > limit) yield break;
                FileAttributes attrs;
                try { attrs = File.GetAttributes(entry); } catch { continue; }
                if (attrs.HasFlag(FileAttributes.ReparsePoint)) continue;
                if (attrs.HasFlag(FileAttributes.Directory))
                {
                    if (d < depth) q.Enqueue((entry, d+1));
                }
                else yield return entry;
            }
        }
    }
    public static string Hash(string path, long sizeLimit = 30_000_000)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Length > sizeLimit) return "limite-de-tamanho";
            using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch { return "indisponivel"; }
    }
    public static bool IsRelated(string name) => Regex.IsMatch(name,
        @"(?i)(roblox|bloxstrap|fishstrap|voidstrap|fluxus|synapse|xeno|krnl|delta|executor|cheat|macro|keyauth|luarmor|codex|arceus|hydrogen|solara|velocity|wave|jjsploit|swift|script)", RegexOptions.CultureInvariant);
    public static string AsLocalTime(long fileTime)
    {
        try { return DateTime.FromFileTimeUtc(fileTime).ToLocalTime().ToString("O"); }
        catch { return "timestamp-invalido"; }
    }
}
