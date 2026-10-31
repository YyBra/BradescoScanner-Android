using BradescoScanner.Models;

namespace BradescoScanner.Engine;

public sealed class ScanContext
{
    public DateTimeOffset Started { get; } = DateTimeOffset.Now;
    public bool Quick { get; }
    public string UserProfile { get; } = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public string LocalAppData { get; } = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    public string Roaming { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    public string Temp { get; } = Path.GetTempPath();
    public string OutputDirectory { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "BradescoScanner", "auditorias");
    public ScanContext(bool quick) { Quick = quick; }
    public DateTimeOffset Since => Started.AddDays(-1);
}
public interface IScanModule
{
    string Name { get; }
    Task<IReadOnlyList<Evidence>> RunAsync(ScanContext context, CancellationToken cancellation);
}
