using System.Text;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Cli
{

    public static class KeygenCommand
    {
        public static int Run(string[] args)
        {
            string  privPath   = CliArgs.Required(args, "--out");
            string? pubPath    = CliArgs.GetOption(args, "--pub");
            string  algName    = CliArgs.GetOption(args, "--algorithm") ?? "ecdsa-p256";
            var     pqcBackend = SignatureAlgorithmInfo.ParsePqcBackend(CliArgs.GetOption(args, "--pqc-backend") ?? "auto");

            var alg = SignatureAlgorithmInfo.ParseName(algName);
            var signer = LocalSignerFactory.Generate(alg, pqcBackend);
            try
            {
                Console.WriteLine($"Generating {alg} keypair ({signer.GetType().Name}) ...");
                WritePrivateKeyFile(privPath, LocalSignerFactory.ExportPrivateKeyPem(signer));
                Console.WriteLine($"Wrote private key to {privPath}");
                if (pubPath is not null)
                {
                    File.WriteAllText(pubPath, LocalSignerFactory.ExportPublicKeyPem(signer));
                    Console.WriteLine($"Wrote public  key to {pubPath}");
                }
            }
            finally
            {
                (signer as IDisposable)?.Dispose();
            }

            return 0;
        }

        private static void WritePrivateKeyFile(string path, string pemContent)
        {
            if (OperatingSystem.IsWindows())
            {
                File.WriteAllText(path, pemContent);
                return;
            }

            var options = new FileStreamOptions
            {
                Mode           = FileMode.Create,
                Access         = FileAccess.Write,
                Share          = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            };
            using var fs = new FileStream(path, options);
            using var sw = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            sw.Write(pemContent);
        }
    }

}
