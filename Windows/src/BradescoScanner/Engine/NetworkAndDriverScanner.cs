using BradescoScanner.Models;
using System.Text.RegularExpressions;

namespace BradescoScanner.Engine;

public sealed class NetworkAndDriverScanner : IScanModule
{
    public string Name => "Rede & Kernel";
    public async Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c,CancellationToken ct)
    {
        var report=new List<Evidence>();
        string dns=await ScanUtil.CommandAsync("ipconfig.exe","/displaydns",6500,ct);
        string[] terms=["keyauth","luarmor","pastebin","wearedevs","scriptblox","roblox"];
        string[] hits=terms.Where(x=>dns.Contains(x,StringComparison.OrdinalIgnoreCase)).ToArray();
        report.Add(ScanUtil.Info("Rede","DNS Cache consultado",
            $"Correspondencias por termo: {string.Join(", ",hits.DefaultIfEmpty("nenhuma"))}. " +
            "Caches DNS tambem contêm entradas de navegacao legitima, podem ser limpos automaticamente e NAO comprovam execucao.",Name));

        string netstat=await ScanUtil.CommandAsync("netstat.exe","-ano",6000,ct);
        int tcp=Regex.Matches(netstat,@"(?im)^\s*TCP\s").Count;
        int udp=Regex.Matches(netstat,@"(?im)^\s*UDP\s").Count;
        report.Add(ScanUtil.Info("Rede","Conexoes atuais - contagem",
            $"TCP: {tcp}; UDP: {udp}. IPs/portas e linhas individuais nao sao copiados ao relatorio.",Name));

        try
        {
            string hosts=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),"drivers","etc","hosts");
            if(File.Exists(hosts))
            {
                string[] lines=File.ReadAllLines(hosts).Where(s=>s.Length>0 && !s.TrimStart().StartsWith("#"))
                    .Where(s=>terms.Any(t=>s.Contains(t,StringComparison.OrdinalIgnoreCase))).Take(35).ToArray();
                if(lines.Length>0) report.Add(ScanUtil.Review("Rede","Hosts tem referencia relacionada",
                    string.Join(" | ",lines.Select(s=>s.Length>160?s[..160]:s))+
                    ". Alteracoes em hosts requerem revisao, mas podem ser administrativas.",Name,hosts));
            }
        }catch(Exception ex){report.Add(ScanUtil.Info("Diagnostico","Arquivo hosts inacessivel",ex.Message,Name));}

        string bcd=await ScanUtil.CommandAsync("bcdedit.exe","/enum",5000,ct);
        foreach(var flag in new[]{"testsigning","nointegritychecks"})
        {
            var line=bcd.Split('\n').FirstOrDefault(l=>l.Contains(flag,StringComparison.OrdinalIgnoreCase));
            if(line!=null)
                report.Add(ScanUtil.Review("Kernel","Flag de inicializacao encontrada",
                    line.Trim()+" | verificar se o valor esta ativo e se existe justificativa legitima.",Name));
        }
        if(bcd.Contains("Access is denied",StringComparison.OrdinalIgnoreCase) ||
           bcd.Contains("Acesso negado",StringComparison.OrdinalIgnoreCase))
            report.Add(ScanUtil.Info("Diagnostico","BCD sem acesso","Sem permissao para consultar inicializacao.",Name));

        string drivers=await ScanUtil.CommandAsync("sc.exe","query type= driver",5500,ct);
        string[] known=["iqvw64e","capcom","gdrv","RTCore64","dbutil_2_3","asio64","atszio64"];
        foreach(var item in known)
        {
            if(drivers.Contains(item,StringComparison.OrdinalIgnoreCase))
                report.Add(ScanUtil.Review("Kernel","Nome de driver para verificacao",
                    item+" apareceu em listagem do Windows. Nome nao confirma vulnerabilidade nem uso malicioso.",Name));
        }
        report.Add(ScanUtil.Info("Diagnostico","Driver enumeration",
            "Drivers consultados via sc.exe; a listagem pode excluir drivers ocultos ou desabilitados. " +
            "Checagem de assinatura de kernel exige correlacao com ferramentas oficiais.",Name));
        return report;
    }
}
