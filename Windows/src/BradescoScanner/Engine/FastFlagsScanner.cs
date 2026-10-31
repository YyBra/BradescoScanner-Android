using System.Text.Json;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>Inspect local Roblox configuration; fastflags are configuration, not proof of server-side effects.</summary>
public sealed class FastFlagsScanner : IScanModule
{
    public string Name => "Roblox FastFlags";
    private static readonly string[] Terms=["Hipheight","Velocity","Collision","Freefall",
        "Timestep","Timeskip","Humanoid","Bounding","ReplicatorAnimation",
        "DFIntTouchSenderMaxBandwidthBps","DFIntMaxFrameBufferSize",
        "DFIntTargetTimeDelayFacctorTenths"];
    public async Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c,CancellationToken cancellation)
    {
        var results=new List<Evidence>();
        var roots=new[]{
            Path.Combine(c.LocalAppData,"Roblox","Versions"),
            Path.Combine(c.LocalAppData,"Bloxstrap"),
            Path.Combine(c.LocalAppData,"Fishstrap"),
            Path.Combine(c.LocalAppData,"Voidstrap")
        };
        int checkedFiles=0;
        foreach(string root in roots)
        {
            if(!Directory.Exists(root))continue;
            foreach(var file in ScanUtil.Discover(root,c.Quick?700:2400,5,cancellation))
            {
                cancellation.ThrowIfCancellationRequested();
                if(!Path.GetFileName(file).Equals("ClientAppSettings.json",StringComparison.OrdinalIgnoreCase))continue;
                checkedFiles++;
                try
                {
                    var info=new FileInfo(file);
                    if(info.Length > 3_000_000)continue;
                    string hash1=ScanUtil.Hash(file);
                    using var doc=JsonDocument.Parse(File.ReadAllText(file));
                    int keys=0;var related=new List<string>();
                    if(doc.RootElement.ValueKind==JsonValueKind.Object)
                    {
                        foreach(var flag in doc.RootElement.EnumerateObject())
                        {
                            keys++;
                            if(Terms.Any(t=>flag.Name.Contains(t,StringComparison.OrdinalIgnoreCase)))
                                related.Add(flag.Name);
                        }
                    }
                    results.Add(ScanUtil.Info("Integridade","ClientAppSettings encontrado",
                        $"{file} | {keys} chaves; modificado {info.LastWriteTime:O}; SHA-256 {hash1}",Name,file));
                    if(related.Count>0)
                        results.Add(ScanUtil.Review("Arquivos","FastFlags com nomes de fisica/movimento",
                            string.Join(", ",related.Take(35)) +
                            ". O Roblox pode ignorar flags e a presenca nao indica vantagem obtida.",Name,file));
                    if(!c.Quick)
                    {
                        await Task.Delay(2000,cancellation);
                        string hash2=ScanUtil.Hash(file);
                        if(hash1!=hash2)
                            results.Add(ScanUtil.Review("Mudancas","ClientAppSettings mudou entre duas leituras",
                                file+" | Intervalo de 2 segundos. Atualizacoes legitimas e sincronizacao podem alterar o arquivo.",Name,file));
                    }
                }catch(OperationCanceledException){throw;}
                catch(Exception ex){results.Add(ScanUtil.Info("Diagnostico","Configuracao FastFlags indisponivel",file+": "+ex.Message,Name));}
                if(checkedFiles>25)break;
            }
        }
        results.Add(ScanUtil.Info("Diagnostico","Busca de configuracoes Roblox",
            $"ClientAppSettings examinados: {checkedFiles}. Verificacao local, sem alteracao de flags.",Name));
        return results;
    }
}
