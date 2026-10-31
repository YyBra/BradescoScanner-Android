using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>Bounded file metadata, file-type and script heuristic checks. No file contents are exported.</summary>
public sealed class FileAndObfuscationScanner : IScanModule
{
    public string Name => "Arquivos & Ofuscacao";
    private static readonly HashSet<string> BinaryExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".sys" };
    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lua", ".luau" };
    private static readonly HashSet<string> CamouflageExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".txt", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".mp3", ".mp4", ".json", ".log", ".tmp" };
    private static readonly string[] ObfuscationTokens =
        ["FromBase64String", "EncodedCommand", "Invoke-Expression", "DownloadString",
         "WriteProcessMemory", "CreateRemoteThread", "VirtualAlloc", "UPX0", ".vmp0", ".themida"];

    public Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c, CancellationToken cancellation) =>
        Task.Run<IReadOnlyList<Evidence>>(() => Scan(c, cancellation), cancellation);

    private List<Evidence> Scan(ScanContext c, CancellationToken ct)
    {
        var result = new List<Evidence>();
        string[] roots = [Path.Combine(c.UserProfile, "Downloads"),
            Path.Combine(c.UserProfile,"Desktop"), c.Temp,
            Path.Combine(c.LocalAppData,"Roblox"),
            Path.Combine(c.LocalAppData,"Bloxstrap"),
            Path.Combine(c.LocalAppData,"Fishstrap")];
        int files = 0, relevant = 0, inaccessible = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(root)) continue;
            var limit = c.Quick ? 450 : 2400;
            foreach (var file in ScanUtil.Discover(root, limit, c.Quick ? 2 : 4, ct))
            {
                ct.ThrowIfCancellationRequested();
                if (!seen.Add(file)) continue;
                files++;
                try
                {
                    FileInfo info = new(file);
                    string name = info.Name, ext = info.Extension;
                    bool target = ScanUtil.IsRelated(name) || ScriptExtensions.Contains(ext) ||
                                  BinaryExtensions.Contains(ext) || CamouflageExtensions.Contains(ext);
                    if (!target) continue;
                    if (info.Length > 80_000_000) continue;
                    relevant++;
                    var relevantName = ScanUtil.IsRelated(name);
                    if (relevantName)
                        result.Add(ScanUtil.Review("Arquivos", "Nome para revisao",
                            $"Arquivo: {file}; Bytes: {info.Length}; Modificado: {info.LastWriteTime:O}; " +
                            "Nome sozinho nao prova execucao ou infracao.", Name, file));

                    if (name.Any(ch => ch is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069'))
                        result.Add(ScanUtil.Review("Ofuscacao", "Direcionalidade Unicode no nome", name, Name, file));
                    if (info.CreationTimeUtc > DateTime.UtcNow.AddHours(4) ||
                        info.LastWriteTimeUtc > DateTime.UtcNow.AddHours(4))
                        result.Add(ScanUtil.Review("Arquivos", "Timestamp no futuro",
                            file + " | comparar fuso/relogio antes de concluir adulteracao.", Name, file));

                    if (c.Quick) continue;
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
                    byte[] prefix = new byte[(int)Math.Min(info.Length, 262144L)];
                    int read = stream.Read(prefix, 0, prefix.Length);
                    if (read == 0) continue;
                    bool mz = read >= 2 && prefix[0] == 0x4D && prefix[1] == 0x5A;
                    bool zip = read >= 4 && prefix[0] == 0x50 && prefix[1] == 0x4B &&
                               prefix[2] == 0x03 && prefix[3] == 0x04;
                    if (CamouflageExtensions.Contains(ext) && (mz || zip))
                        result.Add(ScanUtil.Review("Ofuscacao", "Extensao diferente da assinatura inicial",
                            file + " | assinatura " + (mz ? "MZ" : "ZIP") + 
                            "; arquivos renomeados tambem podem ser legitimos.", Name, file));
                    if (BinaryExtensions.Contains(ext) && read > 1024)
                    {
                        double entropy = Shannon(prefix, read);
                        if (entropy >= 7.35)
                            result.Add(ScanUtil.Review("Ofuscacao", "Entropia alta na amostra",
                                $"{file} | Entropia: {entropy:F3}/8.0 (primeiros {read} bytes). " +
                                "Compactacao, criptografia e binarios assinados podem ter alta entropia.", Name, file));
                        if (relevantName)
                        {
                            string signer = "Sem certificado extraivel";
                            try
                            {
                                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(file));
                                signer = cert.Subject;
                            }
                            catch { }
                            result.Add(ScanUtil.Info("Arquivos", "Certificado do binario",
                                $"{name}: {signer}. Certificado extraido nao garante cadeia Authenticode valida.", Name, file));
                        }
                    }
                    if (ScriptExtensions.Contains(ext) && info.Length <= 2_000_000)
                    {
                        var source = Encoding.Latin1.GetString(prefix, 0, read);
                        var hits = ObfuscationTokens.Where(t => source.Contains(t, StringComparison.OrdinalIgnoreCase)).ToList();
                        if (hits.Count > 0)
                            result.Add(ScanUtil.Review("Ofuscacao", "Termos de automacao/ofuscacao em script",
                                file + " | " + string.Join(", ", hits) + 
                                ". Uso legitimo de PowerShell e de ferramentas de desenvolvimento e comum.", Name, file));
                    }
                    if (relevantName)
                    {
                        string hash = ScanUtil.Hash(file);
                        result.Add(ScanUtil.Info("Integridade", "SHA-256 do arquivo relevante",
                            name + " | " + hash, Name, file));
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch { inaccessible++; }
                if (relevant > (c.Quick ? 120 : 850)) break;
            }
        }
        result.Add(ScanUtil.Info("Diagnostico", "Cobertura da enumeracao de arquivos",
            $"Arquivos visitados: {files}; relevantes avaliados: {relevant}; erros de acesso: {inaccessible}. " +
            "Ha limites de profundidade/quantidade; areas nao examinadas nao podem ser consideradas limpas.", Name));
        return result;
    }
    private static double Shannon(byte[] bytes, int length)
    {
        if (length == 0) return 0;
        int[] counts = new int[256];
        for (int i=0;i<length;i++) counts[bytes[i]]++;
        double e = 0;
        foreach (int count in counts)
        {
            if (count == 0) continue;
            double p = (double)count / length;
            e -= p * Math.Log2(p);
        }
        return e;
    }
}
