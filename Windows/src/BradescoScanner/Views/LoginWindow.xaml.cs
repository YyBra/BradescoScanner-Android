using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace BradescoScanner.Views;

public partial class LoginWindow : Window
{
    // UI gate, NOT encryption. Anyone with machine access can reverse engineer this fixed PIN.
    private const string ExpectedHash="307FACA131557BA3ADEC033E4B8007B819A647B5FBE798C907CF6C2042343AA6";
    private int _attempts;
    private DateTimeOffset _blockedUntil=DateTimeOffset.MinValue;
    private readonly DispatcherTimer _timer=new() { Interval=TimeSpan.FromSeconds(1) };

    public LoginWindow()
    {
        InitializeComponent();
        _timer.Tick += (_,_) => RefreshState();
        _timer.Start();
    }
    private void Close_Click(object sender,RoutedEventArgs e) => Close();
    private void Window_KeyDown(object sender,KeyEventArgs e)
    {
        if(e.Key==Key.Enter) Login();
        if(e.Key==Key.Escape) Close();
    }
    private void Login_Click(object sender,RoutedEventArgs e) => Login();
    private void RefreshState()
    {
        var remaining=_blockedUntil-DateTimeOffset.Now;
        if(remaining>TimeSpan.Zero)
        {
            LoginButton.IsEnabled=false;
            ErrorText.Text=$"Muitas tentativas. Tente novamente em {Math.Ceiling(remaining.TotalSeconds)} segundos.";
        }
        else
        {
            LoginButton.IsEnabled=true;
            if(_blockedUntil!=DateTimeOffset.MinValue)
            {
                ErrorText.Text="";
                _blockedUntil=DateTimeOffset.MinValue;
            }
        }
    }
    private void Login()
    {
        if(DateTimeOffset.Now<_blockedUntil){RefreshState();return;}
        if(ConsentBox.IsChecked!=true)
        {
            ErrorText.Text="Marque a autorização de auditoria antes de continuar.";
            return;
        }
        string hash=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(PasswordField.Password)));
        bool ok=CryptographicOperations.FixedTimeEquals(Convert.FromHexString(hash),
            Convert.FromHexString(ExpectedHash));
        PasswordField.Clear();
        if(ok)
        {
            _timer.Stop();
            var main=new MainWindow { Opacity=0 };
            main.Show();
            var fade=new DoubleAnimation(0,1,TimeSpan.FromMilliseconds(260));
            main.BeginAnimation(OpacityProperty,fade);
            Close();
            return;
        }
        _attempts++;
        ErrorText.Text="Senha incorreta. O acesso não foi liberado.";
        var shake=new DoubleAnimation(-9,9,TimeSpan.FromMilliseconds(55))
        { AutoReverse=true,RepeatBehavior=new RepeatBehavior(3) };
        PasswordShift.BeginAnimation(System.Windows.Media.TranslateTransform.XProperty,shake);
        if(_attempts>=5){_attempts=0;_blockedUntil=DateTimeOffset.Now.AddSeconds(30);RefreshState();}
    }
}
