using System.Windows;
using Fosheptic.Scanner.UI;

namespace Fosheptic.Scanner;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        WindowAnimations.EnableHighRefreshRate();
        base.OnStartup(e);
    }
}
