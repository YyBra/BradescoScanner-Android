using System.Text.Json.Serialization;

namespace BradescoScanner.Models;

public enum FindingLevel { Info, Review, High }
public sealed record Evidence(
    string Category,
    FindingLevel Level,
    string Title,
    string Detail,
    DateTimeOffset ObservedAt,
    string Source = "",
    string Path = "")
{
    [JsonIgnore] public string LevelText => Level switch
    {
        FindingLevel.High => "HIGH",
        FindingLevel.Review => "REVISAR",
        _ => "INFO"
    };
}
public sealed record ScanProgress(string Module, string Message, int Completed, int Total);
public sealed class ScanReport
{
    public string Tool { get; set; } = "Bradesco Scanner Final Edition";
    public string Version { get; set; } = "1.0.0";
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.Now;
    public string Computer { get; set; } = Environment.MachineName;
    public string Os { get; set; } = Environment.OSVersion.ToString();
    public bool Quick { get; set; }
    public List<Evidence> Findings { get; set; } = new();
    public Dictionary<string, int> Counts => new()
    {
        ["Files"] = Findings.Count(f => f.Category is "Arquivos" or "Ofuscacao"),
        ["History"] = Findings.Count(f => f.Category is "Execucao" or "Eventos"),
        ["Indicators"] = Findings.Count(f => f.Level != FindingLevel.Info),
        ["Total"] = Findings.Count
    };
    public string[] Limitations { get; set; } =
    [
        "Coleta autorizada, local e somente leitura.",
        "Sem registro nao significa que o evento nao ocorreu.",
        "Registros de execucao e timestamps nao sao prova isolada de cheat.",
        "Logs podem estar desativados, truncados, indisponiveis ou protegidos.",
        "Assinatura invalida, entropia alta ou ferramentas de desenvolvimento nao comprovam infracao.",
        "Nenhum dado e transmitido automaticamente."
    ];
}
