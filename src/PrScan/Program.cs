using PrScan;
using PrScan.Auth;

System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;

var builder = WebApplication.CreateBuilder(args);
// A placeholder left in AllowedHosts would refuse every request, the Azure DevOps hook included: fail at startup instead.
if (builder.Configuration["AllowedHosts"]?.Contains("FILL-IN", StringComparison.OrdinalIgnoreCase) == true)
    throw new InvalidOperationException("AllowedHosts still holds a FILL-IN placeholder: set it to the host name of PublicBaseUrl;localhost");
builder.Services.AddPrScan(builder.Configuration);
builder.Services.AddPrScanWeb(builder.Environment);

var app = builder.Build();
app.UsePrScanWeb();
app.MapPrScanWeb();
app.Run();

public partial class Program;
