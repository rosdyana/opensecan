using PrScan;
using PrScan.Auth;

System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddPrScan(builder.Configuration);
builder.Services.AddPrScanWeb(builder.Environment);

var app = builder.Build();
app.UsePrScanWeb();
app.MapPrScanWeb();
app.Run();

public partial class Program;
