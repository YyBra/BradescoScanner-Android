using Microsoft.Win32;
using System.Text;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

public sealed class ExecutionHistoryScanner : IScanModule
{
    public string Name => "Rastros de Execucao";
    public Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c, CancellationToken cancellation) =>
        Task.Run<IReadOnlyList<Evidence>>(() => Scan(c,cancellation), cancellation);

    private static string Rot13(string s)
    {
        var b = new StringBuilder(s.Length);
        foreach (char ch in s)
        {
            if (ch is >= 'a' and <= 'z') b.Append((char)('a' + (ch-'a'+13)%26));
            else if (ch is >= 'A' and <= 'Z') b.Append((char)('A' + (ch-'A'+13)%26));
            else b.Append(ch);
        }
        return b.ToString();
    }
    private IReadOnlyList<Evidence> Scan(ScanContext c, CancellationToken ct)
    {
        var list = new List<Evidence>();
        try
        {
            var bamPaths = new[]
            {
                @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
                @"SYSTEM\CurrentControlSet\Services\bam\UserSettings"
            };
            int total = 0, matched = 0;
            foreach (var path in bamPaths)
            {
                using var root = Registry.LocalMachine.OpenSubKey(path);
                if (root == null) continue;
                foreach (var sid in root.GetSubKeyNames().Take(100))
                {
                    using var sub = root.OpenSubKey(sid);
                    if (sub == null) continue;
                    foreach (string valueName in sub.GetValueNames().Take(700))
                    {
                        ct.ThrowIfCancellationRequested(); total++;
                        if (!ScanUtil.IsRelated(valueName)) continue;
                        var raw = sub.GetValue(valueName) as byte[];
                        string date = raw?.Length >= 8 ? ScanUtil.AsLocalTime(BitConverter.ToInt64(raw,0)) : "desconhecido";
                        list.Add(ScanUtil.Review("Execucao", "Registro BAM de aplicativo relacionado",
                            $"{valueName} | horario: {date} | SID: {sid}. BAM nao cobre todas as execucoes.", Name, valueName));
                        matched++; if (matched >= 180) break;
                    }
                    if (matched >= 180) break;
                }
            }
            list.Add(ScanUtil.Info("Diagnostico", "BAM analisado", $"Registros lidos: {total}; nomes relacionados: {matched}.", Name));
        }
        catch(Exception ex) { list.Add(ScanUtil.Info("Diagnostico","BAM indisponivel",ex.Message,Name)); }

        try
        {
            int inspected = 0;
            using var user = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (user != null)
            foreach (var guid in user.GetSubKeyNames())
            {
                using var count = user.OpenSubKey(guid + @"\Count");
                if (count == null) continue;
                foreach (string encoded in count.GetValueNames().Take(650))
                {
                    ct.ThrowIfCancellationRequested(); inspected++;
                    var decoded = Rot13(encoded);
                    if (!ScanUtil.IsRelated(decoded)) continue;
                    var raw = count.GetValue(encoded) as byte[];
                    string last = raw?.Length >= 68 ? ScanUtil.AsLocalTime(BitConverter.ToInt64(raw,60)) : "nao disponivel";
                    list.Add(ScanUtil.Review("Execucao","Entrada UserAssist",
                        decoded + " | Timestamp interpretado: " + last +
                        ". UserAssist nao e historico universal de execucoes.",Name,decoded));
                }
            }
            list.Add(ScanUtil.Info("Diagnostico","UserAssist", $"Entradas examinadas: {inspected}",Name));
        }
        catch(Exception ex) {list.Add(ScanUtil.Info("Diagnostico","UserAssist inacessivel",ex.Message,Name));}

        try
        {
            string folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"Prefetch");
            if(!Directory.Exists(folder)) list.Add(ScanUtil.Info("Diagnostico","Prefetch ausente ou desativado",folder,Name));
            else
            {
                int count=0,matched=0;
                foreach(var file in Directory.EnumerateFiles(folder,"*.pf").Take(c.Quick?500:2500))
                {
                    ct.ThrowIfCancellationRequested(); count++;
                    if(!ScanUtil.IsRelated(Path.GetFileName(file))) continue;
                    var m=File.GetLastWriteTime(file);
                    list.Add(ScanUtil.Review("Execucao","Entrada Prefetch",
                        Path.GetFileName(file)+" | modificacao do .pf: "+m.ToString("O")+
                        ". Nao equivale a hora exata de execucao.",Name,file));
                    if(++matched>120)break;
                }
                list.Add(ScanUtil.Info("Diagnostico","Prefetch", $"Arquivos .pf examinados: {count}; nomes relacionados: {matched}",Name));
            }
        }
        catch(Exception ex){list.Add(ScanUtil.Info("Diagnostico","Prefetch nao disponivel",ex.Message,Name));}

        var pca=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"appcompat","pca");
        foreach(var name in new[]{"PcaAppLaunchDic.txt","PcaGeneralDb0.txt","PcaGeneralDb1.txt"})
        {
            ct.ThrowIfCancellationRequested();
            var path=Path.Combine(pca,name);
            if(!File.Exists(path))continue;
            try
            {
                int lines=0,found=0;
                foreach(var line in File.ReadLines(path))
                {
                    if(++lines>20000)break;
                    if(!ScanUtil.IsRelated(line))continue;
                    list.Add(ScanUtil.Review("Execucao","PCA: referencia relacionada",
                        line.Length>380?line[..380]:line,Name,path));
                    if(++found>100)break;
                }
                list.Add(ScanUtil.Info("Diagnostico","Arquivo PCA lido",$"{name}: {lines} linhas consultadas, {found} correspondencias.",Name,path));
            }
            catch(Exception ex){list.Add(ScanUtil.Info("Diagnostico","PCA sem acesso",name+": "+ex.Message,Name));}
        }
        try
        {
            string baseDir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Microsoft","Windows","WER","ReportArchive");
            int n=0;
            foreach(var dir in Directory.Exists(baseDir)?Directory.EnumerateDirectories(baseDir).Take(400):Enumerable.Empty<string>())
            {
                if(ScanUtil.IsRelated(Path.GetFileName(dir)))
                {
                    list.Add(ScanUtil.Review("Execucao","Relatorio WER relacionado",
                        dir+" | relatorio de crash pode ter origem legitima.",Name,dir));
                    n++;
                }
            }
            list.Add(ScanUtil.Info("Diagnostico","WER", "Pastas relacionadas: "+n,Name));
        }catch(Exception ex){list.Add(ScanUtil.Info("Diagnostico","WER sem leitura",ex.Message,Name));}
        using(var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"))
            list.Add(ScanUtil.Info("Diagnostico","Compatibilidade de aplicativos",
                key==null?"Cache de compatibilidade nao acessivel.":"Cache de compatibilidade presente; nao interpretado como lista completa de execucoes.",Name));
        return list;
    }
}
