namespace PrScan.Setup.Probes;

/// <summary>Outcome of a Test connection button. Message is safe to show: never a response body, never a key.</summary>
public sealed record ProbeResult(bool Ok, string Message, IReadOnlyList<string> Models);
