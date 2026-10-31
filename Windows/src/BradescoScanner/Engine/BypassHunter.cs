using System.Diagnostics.Eventing.Reader;
using Microsoft.Win32;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

public sealed class BypassHunter : IScanModule
{
    public string Name => "Eventos & Servicos";
    public async Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c, CancellationToken cancellation)
    {
        var logs=await Task.Run(()=>InspectEvents(c,cancellation),cancellation);
        foreach(var service in new[]{"EventLog","SysMain","DPS","PcaSvc","DiagTrack"})
        {
            cancellation.ThrowIfCancellationRequested();
            string status=await ScanUtil.CommandAsync("sc.exe","query "+service,3500,cancellation);
            string state=status.Split('\n').FirstOrDefault(x=>x.TrimStart().StartsWith("STATE",StringComparison.OrdinalIgnoreCase)
                || x.TrimStart().StartsWith("ESTADO",StringComparison.OrdinalIgnoreCase))?.Trim() ?? "Estado indisponivel";
            logs.Add(ScanUtil.Info("Servicos",service+": "+state,
                "Estado parado isolado nao indica tentativa de bypass. Avaliar politica de inicializacao e linha do tempo.",Name));
        }
        try
        {
            var prefetch=Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
                "EnablePrefetcher",null);
            logs.Add(ScanUtil.Info("Servicos","Configuracao Prefetch",
                "EnablePrefetcher="+(prefetch?.ToString()??"indisponivel"),Name));
        }
        catch(Exception ex){logs.Add(ScanUtil.Info("Diagnostico","Registro Prefetch",ex.Message,Name));}
        return logs;
    }
    private List<Evidence> InspectEvents(ScanContext c,CancellationToken ct)
    {
        var findings=new List<Evidence>();
        (string channel,int[] ids)[] sources =
        [
            ("Security", [1102,4719,4616,4688]),
            ("System",[104,7036,7040,7045]),
            ("Microsoft-Windows-Windows Defender/Operational",[5007]),
            ("Microsoft-Windows-PowerShell/Operational",[4103,4104])
        ];
        int limit=c.Quick?50:400;
        foreach(var (channel,ids) in sources)
        {
            ct.ThrowIfCancellationRequested();
            int count=0,alerts=0;
            try
            {
                string idFilters=string.Join(" or ",ids.Select(id=>$"EventID={id}"));
                string xpath=$"*[System[({idFilters}) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
                var query=new EventLogQuery(channel,PathType.LogName,xpath)
                    {ReverseDirection=true,TolerateQueryErrors=true};
                using var reader=new EventLogReader(query);
                EventRecord? ev;
                while(count < limit && (ev=reader.ReadEvent())!=null)
                {
                    using(ev)
                    {
                        ct.ThrowIfCancellationRequested();
                        count++;
                        int id=ev.Id;
                        bool highRelevance=id is 1102 or 104 or 4719 or 5007;
                        if(id is 4688 or 4103 or 4104)
                        {
                            // Do not export PowerShell scripts or command lines. Record only matched signatures.
                            string description="";
                            try {description=ev.FormatDescription()??"";}catch{}
                            string[] terms=["wevtutil","Clear-EventLog","fsutil usn","vssadmin delete",
                                "sdelete","cipher /w"];
                            var hit=terms.Where(t=>description.Contains(t,StringComparison.OrdinalIgnoreCase)).ToArray();
                            if(hit.Length==0) continue;
                            findings.Add(ScanUtil.Review("Eventos","Historico de comando potencialmente relevante",
                                $"Canal {channel}; EventId {id}; horario {ev.TimeCreated:O}; " +
                                "termos: "+string.Join(", ",hit)+". Nao identifica intencao.",Name));
                            alerts++;
                        }
                        else if(highRelevance)
                        {
                            string category=id switch
                            {
                                1102 => "Log de auditoria Security limpo",
                                104 => "Evento de limpeza de canal",
                                4719 => "Politica de auditoria alterada",
                                5007 => "Configuracao do Defender modificada",
                                _ => "Evento relevante"
                            };
                            findings.Add(ScanUtil.Review("Eventos",category,
                                $"Canal {channel} | EventId {id} | horario {ev.TimeCreated:O} | " +
                                "Correlacionar com autorizacoes e manutencao legitima.",Name));
                            alerts++;
                        }
                        else if(id is 7040 or 7045)
                        {
                            findings.Add(ScanUtil.Info("Eventos","Mudanca de servico",
                                $"Canal {channel}, evento {id}, horario {ev.TimeCreated:O}. " +
                                "Mudancas de servico tambem ocorrem durante instalacoes.",Name));
                        }
                    }
                }
                findings.Add(ScanUtil.Info("Diagnostico","Canal de eventos consultado",
                    $"{channel}: {count} registros de IDs selecionados, {alerts} indicadores para revisao. " +
                    $"A consulta e limitada aos ultimos 24h e a {limit} registros.",Name));
            }
            catch(Exception ex)
            {
                findings.Add(ScanUtil.Info("Diagnostico","Canal indisponivel: "+channel,
                    ex.GetType().Name+": "+ex.Message+
                    ". Sem acesso nao significa sem atividade.",Name));
            }
        }
        return findings;
    }
}
