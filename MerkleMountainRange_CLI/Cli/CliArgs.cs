namespace Vanaheimr.Mmr.Cli
{

    internal static class CliArgs
    {
        private static readonly HashSet<string> BooleanFlags = new(StringComparer.Ordinal)
        {
            "--json",
            "--quiet",
            "--verbose",
            "--check-revocation",
            "--standard-attrs",
            "--help",
            "-h",
        };

        public static string? GetOption(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++)
                if (args[i] == name) return args[i + 1];
            return null;
        }

        public static bool HasFlag(string[] args, string name)
            => Array.IndexOf(args, name) >= 0;

        public static string Required(string[] args, string name)
            => GetOption(args, name) ?? throw new ArgumentException($"Missing required {name}");

        public static string? Positional(string[] args, int index)
        {
            int seen = 0;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i].StartsWith('-'))
                {
                    if (!BooleanFlags.Contains(args[i]))
                        i++; // skip option value
                    continue;
                }
                if (seen++ == index) return args[i];
            }
            return null;
        }

        public static byte[] ParseHex(string hex)
            => Convert.FromHexString(hex.StartsWith("0x") ? hex[2..] : hex);
    }

}
