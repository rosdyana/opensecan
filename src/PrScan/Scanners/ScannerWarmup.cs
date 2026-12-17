using System.Runtime.CompilerServices;

namespace PrScan.Scanners;

/// <summary>
/// Builds every regular expression and runs each detector once, at startup. NonBacktracking expressions are costly to build (about half a
/// second for the secret detectors on an idle machine, several times that under load): that cost must not fall inside a scanner's timeout.
/// </summary>
public static class ScannerWarmup
{
    public static void Run()
    {
        foreach (var t in new[] { typeof(SecretDetectors), typeof(SecretRedactor), typeof(FileKinds), typeof(SizeScanner), typeof(SecretsScanner), typeof(RuleScanner) })
            RuntimeHelpers.RunClassConstructor(t.TypeHandle);
        // A first match builds the lazily constructed automata.
        _ = SecretDetectors.Find("password: string = \"Zq7Lm3Nb9Vc2Zk5WrTy4Hd\"; Server=db;Database=a;Password=Zq7Lm3Nb9V; ghp_Zq7Lm3Nb9Vc2Zk5WrTy4HdZq7Lm3Nb9Vc2");
        _ = SecretRedactor.Redact("1: -----BEGIN RSA PRIVATE KEY-----\n2: Zq7Lm3Nb9Vc2Zk5WrTy4HdZq7Lm3Nb9Vc2Zk5WrTy4Hd\n3: -----END RSA PRIVATE KEY-----");
        _ = FileKinds.StripComments(["var a = 1; // c"], CommentStyle.C);
    }
}
