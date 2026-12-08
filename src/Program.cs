using WebGuard.Cli;
using WebGuard.Service;
using WebGuard.Tray;

namespace WebGuard;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0].Equals("--service", StringComparison.OrdinalIgnoreCase))
        {
            return WindowsServiceHost.Run();
        }

        if (args.Length > 0 && args[0].Equals("--tray", StringComparison.OrdinalIgnoreCase))
        {
            return await UserSessionTray.RunAsync();
        }

        if (args.Length > 0 && args[0].Equals("--probe", StringComparison.OrdinalIgnoreCase))
        {
            return await LiveAccountTester.RunProbeChildAsync(args.Skip(1).ToArray());
        }

        return await CliHandler.ExecuteAsync(args);
    }
}

