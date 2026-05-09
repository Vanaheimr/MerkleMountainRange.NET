namespace Vanaheimr.Mmr.Cli;

public static class InfoCommand
{
    public static int Run(string[] args)
    {
        string? dir = CliArgs.Positional(args, 0);
        if (dir is null) { Console.Error.WriteLine("Usage: mmr info DIR"); return 2; }

        using var log = SecureLog.Open(dir);
        var snap = log.CurrentSnapshot();

        Console.WriteLine($"Directory  : {dir}");
        Console.WriteLine($"Entries    : {log.EntryCount}");
        Console.WriteLine($"MMR size   : {snap.MmrSize}");
        Console.WriteLine($"Leaf count : {snap.LeafCount}");
        Console.WriteLine($"Root       : {Convert.ToHexString(snap.Root)}");
        return 0;
    }
}
