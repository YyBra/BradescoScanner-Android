using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>Offline export. Baseline compares only explicitly known paths and never equates a missing path with deliberate deletion.</summary>
public static class ReportExporter
{
    private static readonly JsonSerializerOptions Pretty = new()
    {
        WriteIndented=true,
        Converters={new JsonStringEnumConverter()}
    };
    private static readonly (string Folder, string[] Categories)[] Folders =
    [
        ("00_RESUMO",["Diagnostico"]),
        ("01_PROCESSOS_MEMORIA",["Processos"]),
        ("02_EXECUTORES_ARQUIVOS",["Arquivos"]),
        ("03_EXECUCAO",["Execucao"]),
        ("04_USN",["USN"]),
        ("05_EVENTOS_SERVICOS",["Eventos","Servicos"]),
        ("06_OFUSCACAO",["Ofuscacao"]),
        ("07_MACROS_USB",["Macros","USB"]),
        ("08_REDE",["Rede"]),
        ("09_KERNEL",["Kernel"]),
        ("10_FERRAMENTAS",["Ferramentas"]),
        ("11_DIAGNOSTICO_INTEGRIDADE",["Diagnostico","Integridade","Mudancas"])
    ];
    private static string Csv(string? value)
    {
        var s=value??"";
        // Prevent CSV/Excel formula execution when a report is opened in a spreadsheet.
        if(s.Length>0 && "=+-@\t\r".Contains(s[0]))s="'"+s;
        return "\""+s.Replace("\"","\"\"")+"\"";
    }
    public static void CompareAndUpdateBaseline(ScanReport report)
    {
        string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            "BradescoScanner","auditorias");
        Directory.CreateDirectory(root);
        string path=Path.Combine(root,"baseline.json");
        var paths=report.Findings.Where(x=>x.Category=="Integridade" && x.Path.Length>0
                && x.Title=="SHA-256 do arquivo relevante")
            .Select(x=>x.Path).Distinct(StringComparer.OrdinalIgnoreCase).Take(1000).ToList();
        var current=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach(var file in paths)
        {
            if(!File.Exists(file))continue;
            string hash=ScanUtil.Hash(file);
            if(hash.Length==64) current[file]=hash;
        }
        var old=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if(File.Exists(path))
                old=JsonSerializer.Deserialize<Dictionary<string,string>>(File.ReadAllText(path),Pretty)
                    ??new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        }catch(Exception ex)
        {
            report.Findings.Add(ScanUtil.Info("Diagnostico","Baseline anterior corrompido",ex.Message,"Baseline"));
        }
        foreach(var item in current)
        {
            if(!old.TryGetValue(item.Key,out var before)) continue;
            if(before!=item.Value)
                report.Findings.Add(ScanUtil.Review("Mudancas","Hash alterado em caminho conhecido",
                    item.Key+" | SHA-256 antes "+before+" / agora "+item.Value+
                    ". Atualizacoes legitimas tambem alteram hashes.","Baseline",item.Key));
        }
        foreach(var item in old)
        {
            if(current.ContainsKey(item.Key))continue;
            if(!File.Exists(item.Key))
                report.Findings.Add(ScanUtil.Review("Mudancas","Caminho anterior nao encontrado",
                    item.Key+" | O arquivo pode ter sido movido, renomeado, excluido ou tornado inacessivel. " +
                    "Nao ha atribuicao de autor nem recuperacao do conteudo.","Baseline",item.Key));
        }
        report.Findings.Add(ScanUtil.Info("Diagnostico","Comparacao de baseline",
            $"Arquivos com SHA-256 no inventario atual: {current.Count}; itens da referencia anterior: {old.Count}. " +
            "Arquivos nao coletados em varreduras incompletas nao provam ausencia.","Baseline"));
        // Store only known present files; do not erase a previous baseline when current scan is partial.
        if(current.Count>0)
            File.WriteAllText(path,JsonSerializer.Serialize(current,Pretty),Encoding.UTF8);
    }
    public static string Save(ScanReport report)
    {
        string basePath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            "BradescoScanner","auditorias");
        string dir=Path.Combine(basePath,report.CollectedAt.ToString("yyyyMMdd_HHmmss_fff"));
        Directory.CreateDirectory(dir);
        var json=Path.Combine(dir,"Relatorio_Completo.json");
        File.WriteAllText(json,JsonSerializer.Serialize(report,Pretty),Encoding.UTF8);
        var csv=Path.Combine(dir,"Relatorio_Completo.csv");
        WriteCsv(csv,report.Findings);
        var html=Path.Combine(dir,"Relatorio_Completo.html");
        File.WriteAllText(html,Html(report),Encoding.UTF8);
        foreach(var (name,categories) in Folders)
        {
            string sub=Path.Combine(dir,name);
            Directory.CreateDirectory(sub);
            var findings=report.Findings.Where(x=>categories.Contains(x.Category)).ToList();
            WriteCsv(Path.Combine(sub,"evidencias.csv"),findings);
            File.WriteAllText(Path.Combine(sub,"evidencias.json"),JsonSerializer.Serialize(findings,Pretty),Encoding.UTF8);
            using var writer=new StreamWriter(Path.Combine(sub,"LEIA-ME.txt"),false,Encoding.UTF8);
            writer.WriteLine("BRADESCO SCANNER - AUDITORIA AUTORIZADA");
            writer.WriteLine("Secao: "+name);
            writer.WriteLine("Total de evidencias: "+findings.Count);
            writer.WriteLine("Sem logs ou sem resultados NAO significa sem atividade.");
            foreach(var evidence in findings)
                writer.WriteLine($"[{evidence.LevelText}] {evidence.ObservedAt:O} - {evidence.Title}: {evidence.Detail}");
        }
        var hashes=Directory.GetFiles(dir,"*",SearchOption.AllDirectories)
            .Where(x=>!x.EndsWith("SHA256SUMS.txt",StringComparison.OrdinalIgnoreCase))
            .OrderBy(x=>x,StringComparer.OrdinalIgnoreCase)
            .Select(x=>ScanUtil.Hash(x,long.MaxValue)+"  "+Path.GetRelativePath(dir,x).Replace('\\','/'));
        File.WriteAllLines(Path.Combine(dir,"SHA256SUMS.txt"),hashes,Encoding.UTF8);
        return dir;
    }
    private static void WriteCsv(string path,IEnumerable<Evidence> list)
    {
        using var writer=new StreamWriter(path,false,new UTF8Encoding(true));
        writer.WriteLine("Categoria,Severidade,Titulo,Detalhe,DataHora,Origem,Caminho");
        foreach(var e in list)
            writer.WriteLine(string.Join(",",new[]{Csv(e.Category),Csv(e.LevelText),Csv(e.Title),
                Csv(e.Detail),Csv(e.ObservedAt.ToString("O")),Csv(e.Source),Csv(e.Path)}));
    }
    private static string Html(ScanReport report)
    {
        static string Enc(string s)=>WebUtility.HtmlEncode(s);
        var rows=new StringBuilder();
        foreach(var finding in report.Findings)
        {
            string cl=finding.Level==FindingLevel.High?"high":finding.Level==FindingLevel.Review?"review":"info";
            rows.Append("<tr class='").Append(cl).Append("'><td>").Append(Enc(finding.LevelText))
                .Append("</td><td>").Append(Enc(finding.Category)).Append("</td><td>")
                .Append(Enc(finding.Title)).Append("</td><td>").Append(Enc(finding.Detail))
                .Append("</td><td>").Append(Enc(finding.ObservedAt.ToString("O"))).Append("</td></tr>");
        }
        return "<!doctype html><html lang='pt-br'><head><meta charset='utf-8'>" +
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">" +
            "<title>Bradesco Scanner - Relatorio</title><style>" +
            "body{background:#070709;color:#f3f4f6;font:14px system-ui;margin:28px}h1{color:#ff2e43}" +
            "table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px;border-bottom:1px solid #262830}" +
            "td{vertical-align:top;overflow-wrap:anywhere;max-width:60vw}.review td:first-child{color:#ffb800}" +
            ".high td:first-child{color:#ff2e43}.info td:first-child{color:#8a8d98}</style></head>" +
            "<body><h1>BRADESCO SCANNER · FINAL EDITION</h1><p>Auditoria offline e autorizada. " +
            "Indicadores exigem revisao humana.</p><p>Gerado em "+
            Enc(report.CollectedAt.ToString("O"))+"</p><table><thead><tr>" +
            "<th>Grau</th><th>Categoria</th><th>Indicador</th><th>Detalhe</th><th>Momento</th>" +
            "</tr></thead><tbody>"+rows+"</tbody></table></body></html>";
    }
}
