using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr.Cli;

internal static class CliLogger
{
    private static ILoggerFactory? _factory;

    /// <summary>
    /// Erzeugt eine LoggerFactory passend zu den globalen CLI-Flags.
    /// --json schaltet menschenlesbare Console-Logs aus (stderr-only Warnings),
    /// damit stdout für strukturiertes JSON freibleibt.
    /// </summary>
    public static ILoggerFactory Create(string[] args)
    {
        if (_factory is not null) return _factory;

        bool json    = CliArgs.HasFlag(args, "--json");
        bool quiet   = CliArgs.HasFlag(args, "--quiet");
        bool verbose = CliArgs.HasFlag(args, "--verbose");

        var minLevel = quiet
            ? LogLevel.Warning
            : verbose ? LogLevel.Debug : LogLevel.Information;

        _factory = LoggerFactory.Create(builder =>
        {
            builder.SetMinimumLevel(minLevel);
            if (json)
            {
                // Im JSON-Modus loggen wir nur nach stderr und nur Warnungen+,
                // damit stdout sauber bleibt für die strukturierte Ausgabe.
                builder.AddConsole(o =>
                {
                    o.LogToStandardErrorThreshold = LogLevel.Trace;
                });
                builder.SetMinimumLevel(LogLevel.Warning);
            }
            else
            {
                builder.AddSimpleConsole(o =>
                {
                    o.SingleLine        = true;
                    o.IncludeScopes     = false;
                    o.TimestampFormat   = "HH:mm:ss ";
                    o.UseUtcTimestamp   = true;
                });
            }
        });

        return _factory;
    }

    public static ILogger<T> Get<T>(string[] args) => Create(args).CreateLogger<T>();
    public static ILogger    Get(string[] args, string category) => Create(args).CreateLogger(category);

    public static void Shutdown()
    {
        var f = Interlocked.Exchange(ref _factory, null);
        f?.Dispose();
    }
}
