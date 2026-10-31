using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>Discovers locally present forensic tools, but never downloads or launches untrusted binaries.</summary>
public sealed class ExternalToolsOrchestrator : IScanModule
{
    public string Name => "Ferramentas Externas";
    public Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c,CancellationToken ct) =>
        Task.Run<IReadOnlyList<Evidence>>(()=>Scan(c,ct),ct);

    private IReadOnlyList<Evidence> Scan(ScanContext c,CancellationToken ct)
    {
        var list=new List<Evidence>();
        string[] names=["es.exe","everything.exe","JournalTrace.exe","BamParser.exe",
            "LastActivityView.exe","WinPrefetchView.exe","SavedFilesViewer.exe"];
        string[] roots=[Path.Combine(c.UserProfile,"Downloads"),
            Path.Combine(c.UserProfile,"Desktop"),
            Path.Combine(AppContext.BaseDirectory,"Tools")];
        int found=0;
        foreach(var root in roots)
        {
            if(!Directory.Exists(root)) continue;
            foreach(var file in ScanUtil.Discover(root,c.Quick?250:1700,3,ct))
            {
                ct.ThrowIfCancellationRequested();
                var name=Path.GetFileName(file);
                if(!names.Any(n=>name.Contains(Path.GetFileNameWithoutExtension(n),
                    StringComparison.OrdinalIgnoreCase)))continue;
                found++;
                list.Add(ScanUtil.Info("Ferramentas","Ferramenta externa presente",
                    file+" | Ferramenta detectada, mas nao executada automaticamente; " +
                    "executar software baixado sem verificacao e risco.",Name,file));
                if(found>=45)break;
            }
        }
        list.Add(ScanUtil.Info("Diagnostico","Integracao de ferramentas",
            $"Ferramentas locais candidatas: {found}. Downloads automaticos e captura de interface de terceiros desativados.",Name));
        return list;
    }
}
