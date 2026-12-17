namespace PrScan.Pages;

/// <summary>Page numbers and sizes come from the query string, so every value is clamped.</summary>
public static class Paging
{
    public static readonly int[] Sizes = [25, 50, 100];
    public const int MaxPage = 100_000;

    public static int Page(int? p) => Math.Clamp(p ?? 1, 1, MaxPage);
    public static int Size(int? s) => s is { } v && Sizes.Contains(v) ? v : Sizes[0];

    /// <summary>Offset that cannot overflow an int.</summary>
    public static int Offset(int page, int size) => (int)Math.Min((long)(page - 1) * size, int.MaxValue);

    public static int LastPage(long total, int size) => (int)Math.Max(1, Math.Min(MaxPage, (total + size - 1) / size));
}
