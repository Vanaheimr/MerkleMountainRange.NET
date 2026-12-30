namespace Vanaheimr.Mmr.Cli
{

    public static class InfoCommand
    {
        public static int Run(string[] args)
        {
            string? dir = CliArgs.Positional(args, 0);
            if (dir is null) { Console.Error.WriteLine("Usage: mmr info DIR [--json]"); return 2; }

            bool json = CliArgs.HasFlag(args, "--json");

            using var log = SecureLog.OpenReadOnly(dir);
            var snap = log.CurrentSnapshot();

            if (json)
            {
                JsonOutput.Write(new InfoJsonResult(
                    Command:     "info",
                    Directory:   dir,
                    Entries:     log.EntryCount,
                    MmrSize:     snap.MmrSize,
                    LeafCount:   snap.LeafCount,
                    FrameFormat: log.FrameFormat.Name,
                    Root:        snap.Root));
                return 0;
            }

            Console.WriteLine($"Directory  : {dir}");
            Console.WriteLine($"Entries    : {log.EntryCount}");
            Console.WriteLine($"MMR size   : {snap.MmrSize}");
            Console.WriteLine($"Leaf count : {snap.LeafCount}");
            Console.WriteLine($"Root       : {Convert.ToHexString(snap.Root)}");
            return 0;
        }
    }

}
