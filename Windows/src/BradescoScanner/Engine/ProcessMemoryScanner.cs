using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

/// <summary>Read-only inspection of process metadata and a bounded sample of game-process memory.</summary>
public sealed class ProcessMemoryScanner : IScanModule
{
    public string Name => "Processos & Memoria";
    private const uint QueryInformation = 0x0400, VmRead = 0x0010;
    private const uint MemCommit = 0x1000, MemPrivate = 0x20000;
    private const uint PageExecuteReadWrite = 0x40, PageExecuteRead = 0x20;
    private const int MaxRegionQueries = 12000;
    private const int MaxMemoryReadBytes = 8 * 1024 * 1024;
    private static readonly string[] TargetNames = ["RobloxPlayerBeta", "RobloxPlayer", "javaw", "FiveM", "GTA5", "cs2"];
    private static readonly string[] Patterns =
        ["ClientAppSettings", "loadstring", "hookmetamethod", "getgenv", "HumanoidRootPart", "DFIntSimTimestep"];

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryRegion
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State, Protect, Type;
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern UIntPtr VirtualQueryEx(IntPtr process, IntPtr address, out MemoryRegion buffer, UIntPtr length);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool ReadProcessMemory(IntPtr handle, IntPtr address, byte[] buffer, nuint size, out nuint bytesRead);

    public async Task<IReadOnlyList<Evidence>> RunAsync(ScanContext context, CancellationToken ct) =>
        await Task.Run(() => Scan(context, ct), ct);

    private IReadOnlyList<Evidence> Scan(ScanContext ctx, CancellationToken ct)
    {
        var list = new List<Evidence>();
        Process[] all;
        try { all = Process.GetProcesses(); }
        catch (Exception ex) { return [ScanUtil.Info("Processos", "Lista inacessivel", ex.Message, Name)]; }

        list.Add(ScanUtil.Info("Processos", "Processos ativos", all.Length + " processos atualmente visiveis.", Name));
        int checkedCount = 0;
        foreach (var p in all)
        {
            try
            {
                ct.ThrowIfCancellationRequested();
                var name = p.ProcessName;
                bool target = TargetNames.Contains(name, StringComparer.OrdinalIgnoreCase);
                if (!target && !ScanUtil.IsRelated(name)) continue;
                if (++checkedCount > (ctx.Quick ? 15 : 40)) break;
                var detail = "PID " + p.Id + " | " + name;
                string path = "";
                try { path = p.MainModule?.FileName ?? ""; } catch { }
                if (path.Length > 0) detail += " | " + path;
                try { detail += " | Inicio: " + p.StartTime.ToString("O"); } catch { }
                list.Add(ScanUtil.Info("Processos", "Processo relacionado em execucao", detail, Name, path));

                if (!target || ctx.Quick) continue;
                if (p.Id == Environment.ProcessId) continue;
                var handle = OpenProcess(QueryInformation | VmRead, false, unchecked((uint)p.Id));
                if (handle == IntPtr.Zero)
                {
                    list.Add(ScanUtil.Info("Processos", "Memoria restrita", "Sem acesso de leitura ao PID " + p.Id, Name));
                    continue;
                }
                try
                {
                    int regions = 0, privateExec = 0, rwx = 0, sampled = 0;
                    var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    ulong address = 0;
                    while (regions++ < MaxRegionQueries && address < 0x00007FFFFFFF0000UL)
                    {
                        if ((regions & 255) == 0) ct.ThrowIfCancellationRequested();
                        var result = VirtualQueryEx(handle, new IntPtr(unchecked((long)address)), out var region,
                            (UIntPtr)(uint)Marshal.SizeOf<MemoryRegion>());
                        if (result == UIntPtr.Zero) break;
                        ulong baseAddress = unchecked((ulong)region.BaseAddress.ToInt64());
                        ulong size = region.RegionSize.ToUInt64();
                        ulong next = baseAddress + Math.Max(4096UL, size);
                        if (next <= address) break;
                        address = next;
                        if (region.State != MemCommit || region.Type != MemPrivate) continue;
                        uint protect = region.Protect & 0xFF;
                        if (protect != PageExecuteReadWrite && protect != PageExecuteRead) continue;
                        privateExec++;
                        if (protect == PageExecuteReadWrite) rwx++;
                        // Sample only a bounded amount of memory from a user-approved GAME process; never store content.
                        if (sampled >= MaxMemoryReadBytes || size == 0) continue;
                        var n = (int)Math.Min(Math.Min(size, 131072UL), (ulong)(MaxMemoryReadBytes-sampled));
                        if (n < 128) continue;
                        byte[] buffer = new byte[n];
                        if (!ReadProcessMemory(handle, region.BaseAddress, buffer, (nuint)n, out var read)) continue;
                        sampled += (int)read;
                        var ascii = Encoding.Latin1.GetString(buffer, 0, (int)read);
                        foreach (string term in Patterns)
                            if (ascii.Contains(term, StringComparison.OrdinalIgnoreCase)) found.Add(term);
                    }
                    list.Add(ScanUtil.Info("Processos", "Mapeamento da memoria do jogo",
                        $"PID {p.Id} | regioes privadas executaveis: {privateExec}; RWX: {rwx}; " +
                        $"bytes amostrados: {sampled}; limite de consulta: {MaxRegionQueries}. " +
                        "Memoria privada executavel tambem pode ser JIT legitimo.", Name));
                    if (found.Count > 0)
                        list.Add(ScanUtil.Review("Processos", "Assinaturas genericas na memoria",
                            "Termos: " + string.Join(", ", found) +
                            ". Termos na RAM nao identificam automaticamente exploit ou cheat.", Name));
                }
                finally { CloseHandle(handle); }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                list.Add(ScanUtil.Info("Diagnostico", "Inspecao parcial", ex.GetType().Name, Name));
            }
            finally { p.Dispose(); }
        }
        foreach (var p in all) p.Dispose();
        return list;
    }
}
