using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using BradescoScanner.Engine;
using BradescoScanner.Models;

namespace BradescoScanner.Views;

public partial class MainWindow : Window
{
    private readonly ForensicEngine _engine=new();
    private readonly ObservableCollection<Evidence> _rows=new();
    private ICollectionView? _view;
    private CancellationTokenSource? _cts;
    private ScanReport? _report;
    private string _lastOutput="";
    private static readonly string[][] Filters =
    [
        [],
        ["Processos"],
        ["Arquivos","Integridade"],
        ["Execucao"],
        ["USN","Arquivos"],
        ["Eventos","Servicos"],
        ["Ofuscacao"],
        ["Macros","USB"],
        ["Rede"],
        ["Kernel"],
        ["Ferramentas"],
        ["Diagnostico","Integridade","Mudancas"]
    ];
    private static readonly string[] Titles =
    [
        "Visão geral","Processos & Memória","Executores & Cheats","Rastros de Execução",
        "USN Journal & Arquivos","Caçador de Bypass","Ofuscação & Packers",
        "Macros & USB","Rede, DNS & Auth","Kernel & Drivers",
        "Ferramentas Externas","Diagnóstico & Exportação"
    ];
    public MainWindow()
    {
        InitializeComponent();
        _view=CollectionViewSource.GetDefaultView(_rows);
        _view.Filter=Filter;
        FindingsList.ItemsSource=_view;
        NavigationList.SelectedIndex=0;
        RefreshFilter();
        FindingsList.MouseDoubleClick += Findings_DoubleClick;
    }
    private bool Filter(object value)
    {
        if(value is not Evidence e)return false;
        int index=Math.Clamp(NavigationList?.SelectedIndex??0,0,Filters.Length-1);
        var cats=Filters[index];
        if(cats.Length>0 && !cats.Contains(e.Category,StringComparer.OrdinalIgnoreCase))return false;
        string search=SearchBox?.Text?.Trim()??"";
        return search.Length==0 ||
            e.Title.Contains(search,StringComparison.OrdinalIgnoreCase) ||
            e.Detail.Contains(search,StringComparison.OrdinalIgnoreCase) ||
            e.Category.Contains(search,StringComparison.OrdinalIgnoreCase) ||
            e.Path.Contains(search,StringComparison.OrdinalIgnoreCase);
    }
    private void RefreshFilter()
    {
        if(_view==null)return;
        _view.Refresh();
        var index=Math.Clamp(NavigationList.SelectedIndex,0,Titles.Length-1);
        SectionTitle.Text=Titles[index];
        LineCount.Text="• "+_view.Cast<object>().Count()+" linhas";
    }
    private void Navigation_SelectionChanged(object sender,SelectionChangedEventArgs e) => RefreshFilter();
    private void Search_TextChanged(object sender,TextChangedEventArgs e) => RefreshFilter();
    private void Full_Click(object sender,RoutedEventArgs e) => _=StartScan(false);
    private void Quick_Click(object sender,RoutedEventArgs e) => _=StartScan(true);

    private async Task StartScan(bool quick)
    {
        if(_cts!=null)return;
        var confirmation=MessageBox.Show(
            "A auditoria é autorizada pelo dono do computador?\n\n" +
            "O aplicativo verificará registros e metadados visíveis, sem alterar logs ou " +
            "transmitir arquivos. Os resultados podem conter nomes de caminhos pessoais. " +
            "Confirme apenas com autorização explícita.\n\nIniciar agora?",
            "Autorização necessária",MessageBoxButton.YesNo,MessageBoxImage.Question);
        if(confirmation!=MessageBoxResult.Yes)return;
        _cts=new CancellationTokenSource();
        FullButton.IsEnabled=false;QuickButton.IsEnabled=false;CancelButton.IsEnabled=true;
        StatusBadge.Text="● VARREDURA EM ANDAMENTO";
        ProgressText.Text="Iniciando coleta read-only...";
        try
        {
            var progress=new Progress<ScanProgress>(p=>
                ProgressText.Text=$"[{p.Completed}/{p.Total}] {p.Module} — {p.Message}");
            var report=await _engine.RunAsync(quick,progress,_cts.Token);
            ProgressText.Text="Finalizando baseline e exportação local...";
            string path=await Task.Run(()=>
            {
                ReportExporter.CompareAndUpdateBaseline(report);
                return ReportExporter.Save(report);
            },_cts.Token);
            _lastOutput=path;
            _report=report;
            _rows.Clear();
            foreach(var finding in report.Findings)_rows.Add(finding);
            FilesKpi.Text=report.Findings.Count(x=>x.Category=="Arquivos").ToString("N0");
            HistoryKpi.Text=report.Findings.Count(x=>x.Category is "Execucao" or "Eventos").ToString("N0");
            ReviewKpi.Text=report.Findings.Count(x=>x.Level!=FindingLevel.Info).ToString("N0");
            ChangesKpi.Text=report.Findings.Count(x=>x.Category=="Mudancas").ToString("N0");
            RefreshFilter();
            ProgressText.Text="Auditoria concluída. Relatórios em: "+path;
            MessageBox.Show("Coleta finalizada. Relatórios locais por categoria:\n"+path,
                "Bradesco Scanner",MessageBoxButton.OK,MessageBoxImage.Information);
        }
        catch(OperationCanceledException)
        {
            ProgressText.Text="Coleta cancelada: nenhum resultado parcial foi exportado.";
        }
        catch(Exception ex)
        {
            ProgressText.Text="Falha da coleta: "+ex.Message;
            MessageBox.Show(ex.ToString(),"Falha de varredura",MessageBoxButton.OK,MessageBoxImage.Warning);
        }
        finally
        {
            _cts.Dispose();_cts=null;
            FullButton.IsEnabled=true;QuickButton.IsEnabled=true;CancelButton.IsEnabled=false;
            StatusBadge.Text="● LOCAL / OFFLINE";
        }
    }
    private void Cancel_Click(object sender,RoutedEventArgs e) => _cts?.Cancel();
    private void Export_Click(object sender,RoutedEventArgs e)
    {
        if(_report==null){MessageBox.Show("Execute uma auditoria primeiro.");return;}
        try
        {
            if(_lastOutput.Length>0 && Directory.Exists(_lastOutput))
                Process.Start(new ProcessStartInfo("explorer.exe",_lastOutput){UseShellExecute=true});
            else MessageBox.Show("O diretório anterior de relatórios não está disponível.");
        }
        catch(Exception ex){MessageBox.Show(ex.Message,"Falha ao abrir relatório");}
    }
    private void Findings_DoubleClick(object sender,MouseButtonEventArgs e) => CopySelected();
    private void Copy_Click(object sender,RoutedEventArgs e) => CopySelected();
    private void CopySelected()
    {
        if(FindingsList.SelectedItem is not Evidence evidence)return;
        try
        {
            Clipboard.SetText($"[{evidence.LevelText}] {evidence.Category}: {evidence.Title}\n"+
                evidence.Detail+"\nOrigem: "+evidence.Source+"\n"+evidence.Path);
        }catch(Exception ex){ProgressText.Text="Clipboard indisponível: "+ex.Message;}
    }
    private void OpenPath_Click(object sender,RoutedEventArgs e)
    {
        if(FindingsList.SelectedItem is not Evidence {Path.Length: >0} evidence)return;
        if(!File.Exists(evidence.Path) && !Directory.Exists(evidence.Path))
        {
            MessageBox.Show("O caminho não existe ou não está acessível.");return;
        }
        try
        {
            var path=evidence.Path.Replace("\"","");
            Process.Start(new ProcessStartInfo("explorer.exe",$"/select,\"{path}\""){UseShellExecute=true});
        }
        catch(Exception ex){MessageBox.Show(ex.Message,"Explorer");}
    }
}
