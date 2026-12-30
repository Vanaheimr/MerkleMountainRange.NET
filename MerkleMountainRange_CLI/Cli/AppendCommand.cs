using System.Globalization;
using System.Text;

namespace Vanaheimr.Mmr.Cli
{

    public static class AppendCommand
    {
        public static int Run(string[] args)
        {
            string? dir = CliArgs.Positional(args, 0);
            if (dir is null)
            {
                Console.Error.WriteLine("Usage: mmr append DIR --data UTF8 [--producer ID --seq INT64] [--json]");
                return 2;
            }

            string  data     = CliArgs.Required(args, "--data");
            string? producer = CliArgs.GetOption(args, "--producer");
            string? seqStr   = CliArgs.GetOption(args, "--seq");
            bool    json     = CliArgs.HasFlag(args, "--json");

            AppendOptions? appendOpts = null;
            if (producer is not null || seqStr is not null)
            {
                if (producer is null || seqStr is null)
                    throw new ArgumentException("Both --producer and --seq must be provided together.");
                long seq = long.Parse(seqStr, NumberStyles.Integer, CultureInfo.InvariantCulture);
                appendOpts = new AppendOptions(producer, seq);
            }

            using var log = SecureLog.Open(dir);
            var res = log.Append(Encoding.UTF8.GetBytes(data), appendOpts);

            if (json)
            {
                JsonOutput.Write(new AppendJsonResult(
                    Command:      "append",
                    Directory:    dir,
                    LeafIndex:    res.LeafIndex,
                    LeafPosition: res.LeafPosition,
                    MmrSize:      res.NewSize,
                    LeafCount:    log.EntryCount,
                    Root:         res.Root));
                return 0;
            }

            Console.WriteLine($"Leaf index : {res.LeafIndex}");
            Console.WriteLine($"Leaf pos   : {res.LeafPosition}");
            Console.WriteLine($"MMR size   : {res.NewSize}");
            Console.WriteLine($"Leaf count : {log.EntryCount}");
            Console.WriteLine($"Root       : {Convert.ToHexString(res.Root)}");
            return 0;
        }
    }

}
