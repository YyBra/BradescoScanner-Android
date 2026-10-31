using BradescoScanner.Models;
using Microsoft.Win32;
using System.Text;

namespace BradescoScanner.Engine;

public sealed class MacroAndUsbScanner : IScanModule
{
    public string Name => "Macros & USB";
    public Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c,CancellationToken ct) =>
        Task.Run<IReadOnlyList<Evidence>>(()=>Scan(c,ct),ct);

    private IReadOnlyList<Evidence> Scan(ScanContext c,CancellationToken ct)
    {
        var result=new List<Evidence>();
        try
        {
            using var root=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if(root==null)
                result.Add(ScanUtil.Info("Diagnostico","USBSTOR nao acessivel",
                    "Registro pode estar ausente ou protegido; historico nao e completo.",Name));
            else
            {
                int devices=0;
                foreach(var device in root.GetSubKeyNames().Take(120))
                {
                    ct.ThrowIfCancellationRequested();
                    if(device.Contains("CdRom",StringComparison.OrdinalIgnoreCase))continue;
                    using var key=root.OpenSubKey(device);
                    foreach(var instance in (key?.GetSubKeyNames()??[]).Take(20))
                    {
                        devices++;
                        result.Add(ScanUtil.Info("USB","Dispositivo visto pelo Windows",
                            device+" | ID: "+instance+". Presenca no registro nao confirma uso durante partida.",Name));
                        if(devices>=100)break;
                    }
                    if(devices>=100)break;
                }
                result.Add(ScanUtil.Info("Diagnostico","Entradas USBSTOR",devices+" enumeradas; registro nao fornece historico perfeito.",Name));
            }
        }catch(Exception ex){result.Add(ScanUtil.Info("Diagnostico","USBSTOR restrito",ex.Message,Name));}

        string[] roots=[Path.Combine(c.UserProfile,"Downloads"),Path.Combine(c.UserProfile,"Desktop"),c.Temp];
        string[] names=["autohotkey","autoit","tgmacro","tinytask","autoclick","pulover","macrorecorder","ahk2exe","gsautoclicker"];
        int inspected=0;
        foreach(var root in roots)
        {
            if(!Directory.Exists(root))continue;
            foreach(var path in ScanUtil.Discover(root,c.Quick?400:1800,3,ct))
            {
                ct.ThrowIfCancellationRequested();
                inspected++;
                string name=Path.GetFileName(path);
                bool related=names.Any(n=>name.Contains(n,StringComparison.OrdinalIgnoreCase));
                bool script=path.EndsWith(".ahk",StringComparison.OrdinalIgnoreCase)
                    ||path.EndsWith(".tgm",StringComparison.OrdinalIgnoreCase)
                    ||path.EndsWith(".tmacroproj",StringComparison.OrdinalIgnoreCase);
                if(related||script)
                    result.Add(ScanUtil.Review("Macros","Arquivo de automacao ou macro",
                        path+" | Identificacao por nome ou extensao; uso legitimo de macros e comum.",Name,path));
                if(c.Quick || !path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))continue;
                try
                {
                    using var stream=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
                    var b=new byte[(int)Math.Min(320000L,stream.Length)];
                    int n=stream.Read(b,0,b.Length);
                    var text=Encoding.Latin1.GetString(b,0,n);
                    if(text.Contains("AutoHotkey",StringComparison.OrdinalIgnoreCase) ||
                       text.Contains("Ahk2Exe",StringComparison.OrdinalIgnoreCase))
                        result.Add(ScanUtil.Review("Macros","Binario com marca textual AutoHotkey",
                            path+" | Marcador sozinho nao prova macro ativo ou cheat.",Name,path));
                }catch { }
            }
        }
        result.Add(ScanUtil.Info("Diagnostico","Busca de macros",
            $"{inspected} arquivos visitados nos locais selecionados; busca limitada em profundidade e tamanho.",Name));
        return result;
    }
}
