using PrScan;
using PrScan.Auth;
using PrScan.Setup;

System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;

var builder = WebApplication.CreateBuilder(args);
// A placeholder left in AllowedHosts would refuse every request, the Azure DevOps hook included: fail at startup instead.
if (builder.Configuration["AllowedHosts"]?.Contains("FILL-IN", StringComparison.OrdinalIgnoreCase) == true)
    throw new InvalidOperationException("AllowedHosts still holds a FILL-IN placeholder: set it to the host name of PublicBaseUrl;localhost");
builder.Services.AddPrScan(builder.Configuration);
builder.Services.AddPrScanWeb(builder.Environment);

var app = builder.Build();
// Values entered in the setup wizard are the LAST configuration source: they win over appsettings and the environment.
// Added after Build, not before, so that sources a test host adds late (and so the data directory) are already in place;
// nothing has read the options yet at this point.
((ConfigurationManager)app.Configuration).AddProtectedSettings(app.Configuration["PrScan:DataDirectory"] ?? "");
app.UsePrScanWeb();
app.MapPrScanWeb();
app.Run();

public partial class Program;
