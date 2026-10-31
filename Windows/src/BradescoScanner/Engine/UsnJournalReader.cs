using BradescoScanner.Models;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace BradescoScanner.Engine;

/// <summary>Queries NTFS USN journal metadata in read-only mode. Does not claim deleted-file recovery.</summary>
public sealed class UsnJournalReader : IScanModule
{
    public string Name => "USN Journal & Integridade";
    private const uint OpenExisting=3, FileShareRead=1,FileShareWrite=2,GenericRead=0x80000000;
    private const uint FsctlQueryUsnJournal=0x000900F4;
    [StructLayout(LayoutKind.Sequential)]
    private struct UsnJournalData
    {
        public ulong UsnJournalId;
        public long FirstUsn,NextUsn,LowestValidUsn,MaxUsn;
        public ulong MaximumSize,AllocationDelta;
    }
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr security,
        uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern bool DeviceIoControl(SafeFileHandle h,uint control,IntPtr input,uint inputSize,
        out UsnJournalData data,uint outputSize,out uint returned,IntPtr overlapped);

    public Task<IReadOnlyList<Evidence>> RunAsync(ScanContext c, CancellationToken cancellation) =>
        Task.Run<IReadOnlyList<Evidence>>(() => Scan(c,cancellation),cancellation);
    private IReadOnlyList<Evidence> Scan(ScanContext c,CancellationToken ct)
    {
        var list=new List<Evidence>();
        string systemDrive=Path.GetPathRoot(Environment.SystemDirectory)??"C:\\";
        string letter=systemDrive.TrimEnd('\\');
        try
        {
            using var volume=CreateFile(@"\\.\"+letter,GenericRead,FileShareRead|FileShareWrite,
                IntPtr.Zero,OpenExisting,0,IntPtr.Zero);
            if(volume.IsInvalid)
            {
                list.Add(ScanUtil.Info("Diagnostico","USN nao consultado",
                    "Abertura somente leitura do volume foi bloqueada. Codigo Win32: "+Marshal.GetLastWin32Error(),Name));
                return list;
            }
            if(!DeviceIoControl(volume,FsctlQueryUsnJournal,IntPtr.Zero,0,out var data,
                (uint)Marshal.SizeOf<UsnJournalData>(),out var bytes,IntPtr.Zero))
            {
                list.Add(ScanUtil.Info("Diagnostico","USN indisponivel",
                    "FSCTL_QUERY_USN_JOURNAL retornou "+Marshal.GetLastWin32Error()+
                    ". Volume pode nao ser NTFS ou acesso foi negado.",Name));
                return list;
            }
            list.Add(ScanUtil.Info("USN","Metadados do diario NTFS",
                $"Volume {letter} | Journal ID: {data.UsnJournalId:X16}; NextUsn: {data.NextUsn}; " +
                $"FirstUsn: {data.FirstUsn}; LowestValidUsn: {data.LowestValidUsn}; retorno: {bytes} bytes. " +
                "Isso NAO enumera historico de arquivos deletados.",Name));
            Directory.CreateDirectory(c.OutputDirectory);
            var statePath=Path.Combine(c.OutputDirectory,"usn-baseline.json");
            if(File.Exists(statePath))
            {
                try
                {
                    using var doc=JsonDocument.Parse(File.ReadAllText(statePath));
                    if(doc.RootElement.TryGetProperty("JournalId",out var old) &&
                       old.TryGetUInt64(out ulong oldId) && oldId!=data.UsnJournalId)
                        list.Add(ScanUtil.Review("USN","Identificador do journal diferente",
                            $"Anterior: {oldId:X16}, atual: {data.UsnJournalId:X16}. " +
                            "Pode ocorrer por manutencao, recriacao de diario ou formatacao. Revisar.",Name));
                    if(doc.RootElement.TryGetProperty("NextUsn",out var next) &&
                       next.TryGetInt64(out long oldNext) && data.NextUsn<oldNext)
                        list.Add(ScanUtil.Review("USN","NextUsn diminuiu entre consultas",
                            $"Anterior: {oldNext}, atual: {data.NextUsn}. Pode indicar reinicializacao, " +
                            "mudanca de volume ou outro fator; nao comprova limpeza maliciosa.",Name));
                }catch(Exception ex){list.Add(ScanUtil.Info("Diagnostico","Baseline USN nao analisado",ex.Message,Name));}
            }
            File.WriteAllText(statePath,JsonSerializer.Serialize(new {
                JournalId=data.UsnJournalId, NextUsn=data.NextUsn,CollectedAt=DateTimeOffset.Now
            }));
        }
        catch(Exception ex){list.Add(ScanUtil.Info("Diagnostico","Consulta USN falhou",ex.Message,Name));}
        ct.ThrowIfCancellationRequested();
        try
        {
            string recycle=Path.Combine(systemDrive,"$Recycle.Bin");
            if(Directory.Exists(recycle))
            {
                int relevant=0,scanned=0;
                foreach(var path in ScanUtil.Discover(recycle,600,2,ct))
                {
                    scanned++;
                    if(!Path.GetFileName(path).StartsWith("$I",StringComparison.OrdinalIgnoreCase))continue;
                    if(!ScanUtil.IsRelated(path))continue;
                    relevant++;
                    list.Add(ScanUtil.Review("USN","Entrada de metadados da Lixeira",
                        path+" | informacao local e parcial; nao afirma a origem da exclusao.",Name,path));
                }
                list.Add(ScanUtil.Info("Diagnostico","Lixeira",
                    $"Metadados visiveis: {scanned}; nomes relacionados: {relevant}.",Name));
            }
        }catch(Exception ex){list.Add(ScanUtil.Info("Diagnostico","Lixeira inacessivel",ex.Message,Name));}
        return list;
    }
}
