using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Cli;

public static class KeygenCommand
{
    public static int Run(string[] args)
    {
        string  privPath = CliArgs.Required(args, "--out");
        string? pubPath  = CliArgs.GetOption(args, "--pub");
        string  algName  = CliArgs.GetOption(args, "--algorithm") ?? "ecdsa-p256";

        var alg = SignatureAlgorithmInfo.ParseName(algName);
        Console.WriteLine($"Generating {alg} keypair ...");

        if (!SignatureAlgorithmInfo.IsBouncyCastle(alg))
        {
            using var ec = EcdsaLocalSigner.Generate(alg);
            File.WriteAllText(privPath, ec.ExportPrivateKeyPem());
            Console.WriteLine($"Wrote private key to {privPath}");
            if (pubPath is not null)
            {
                File.WriteAllText(pubPath, ec.ExportPublicKeyPem());
                Console.WriteLine($"Wrote public  key to {pubPath}");
            }
        }
        else
        {
            var bc = BouncyCastleLocalSigner.Generate(alg);
            File.WriteAllText(privPath, bc.ExportPrivateKeyPem());
            Console.WriteLine($"Wrote private key to {privPath}");
            if (pubPath is not null)
            {
                File.WriteAllText(pubPath, bc.ExportPublicKeyPem());
                Console.WriteLine($"Wrote public  key to {pubPath}");
            }
        }

        return 0;
    }
}
