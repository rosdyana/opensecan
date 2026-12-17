namespace PrScan.Scanning;

/// <summary>A scan error whose message is short and safe to store, post and show.</summary>
public sealed class ScanFailedException(string message) : Exception(message);
