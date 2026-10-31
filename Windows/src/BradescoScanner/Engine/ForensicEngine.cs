using System.Collections.Concurrent;
using BradescoScanner.Models;

namespace BradescoScanner.Engine;

public sealed class ForensicEngine
{
    private readonly IScanModule[] _modules =
    [
        new ProcessMemoryScanner(),
        new FastFlagsScanner(),
        new FileAndObfuscationScanner(),
        new ExecutionHistoryScanner(),
        new UsnJournalReader(),
        new BypassHunter(),
        new MacroAndUsbScanner(),
        new NetworkAndDriverScanner(),
        new ExternalToolsOrchestrator()
    ];
    public async Task<ScanReport> RunAsync(bool quick, IProgress<ScanProgress>? progress, CancellationToken cancellation)
    {
        var context = new ScanContext(quick);
        var results = new ConcurrentBag<Evidence>();
        var done = 0;
        await Task.WhenAll(_modules.Select(async module =>
        {
            cancellation.ThrowIfCancellationRequested();
            try
            {
                var items = await module.RunAsync(context, cancellation);
                foreach (var item in items) results.Add(item);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                results.Add(new Evidence("Diagnostico", FindingLevel.Info,
                    module.Name + ": acesso indisponivel",
                    ex.GetType().Name + ": " + ex.Message, DateTimeOffset.Now, module.Name));
            }
            finally
            {
                var value = Interlocked.Increment(ref done);
                progress?.Report(new ScanProgress(module.Name, "Módulo concluído", value, _modules.Length));
            }
        }));
        return new ScanReport
        {
            CollectedAt = DateTimeOffset.Now,
            Quick = quick,
            Findings = results.OrderByDescending(x => x.Level).ThenByDescending(x => x.ObservedAt)
                .ThenBy(x => x.Category).ToList()
        };
    }
}
