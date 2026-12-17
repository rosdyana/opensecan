using System.Diagnostics;
using System.Xml;

namespace PrScan.Tests;

/// <summary>
/// The install script cannot run here, so the things it relies on are checked where that is cheap: the shape of the web.config that
/// dotnet publish writes, and the guards the script text must keep.
/// </summary>
public class PublishShapeTests
{
    private static string RepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "PrScan.slnx"))) d = d.Parent;
        return d?.FullName ?? throw new InvalidOperationException("repository root not found");
    }

    [Fact]
    public async Task Publish_for_windows_writes_the_web_config_the_install_script_expects_and_leaves_the_lock_file_alone()
    {
        var root = RepoRoot();
        var lockFile = Path.Combine(root, "src", "PrScan", "packages.lock.json");
        var before = await File.ReadAllTextAsync(lockFile);
        var outDir = Path.Combine(Path.GetTempPath(), "prscan-publish-" + Guid.NewGuid().ToString("N"));
        try
        {
            var psi = new ProcessStartInfo("dotnet") { WorkingDirectory = root, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (var a in new[] { "publish", "src/PrScan", "-c", "Release", "-r", "win-x64", "--self-contained", "false", "-p:RestoreLockedMode=true", "-o", outDir })
                psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            Assert.True(p.ExitCode == 0, await stdout + await stderr);

            Assert.True(File.Exists(Path.Combine(outDir, "PrScan.dll")));
            Assert.True(File.Exists(Path.Combine(outDir, "PrScan.exe")));
            Assert.True(File.Exists(Path.Combine(outDir, "wwwroot", "css", "site.css")));
            Assert.False(File.Exists(Path.Combine(outDir, "appsettings.Development.json")));

            var doc = new XmlDocument();
            doc.Load(Path.Combine(outDir, "web.config"));
            var asp = doc.SelectSingleNode("//aspNetCore")!;
            Assert.NotNull(asp);
            Assert.Equal("system.webServer", asp.ParentNode!.Name);
            Assert.Equal("location", asp.ParentNode.ParentNode!.Name); // the script keeps this wrapper as it is
            Assert.Equal("inprocess", asp.Attributes!["hostingModel"]!.Value);
            Assert.Null(doc.DocumentElement!.SelectSingleNode("system.webServer")); // not a direct child: why a plain property path fails
        }
        finally
        {
            try { Directory.Delete(outDir, true); } catch (IOException) { /* temp cleanup is best effort */ }
        }
        Assert.Equal(before, await File.ReadAllTextAsync(lockFile));
    }

    [Fact]
    public async Task Install_script_keeps_its_safety_guards_and_the_untested_note()
    {
        var text = await File.ReadAllTextAsync(Path.Combine(RepoRoot(), "deploy", "Install-PrScan.ps1"));
        Assert.Contains("NOT TESTED ON WINDOWS", text);
        Assert.Contains("SelectSingleNode('//aspNetCore')", text);
        Assert.DoesNotContain(".'system.webServer'", text);
        Assert.Contains("/XF appsettings.Production.json", text);
        Assert.Contains("Test-SameOrInside", text);
        Assert.Contains("GetFullPath", text);
        Assert.Contains("$appInit -and", text);
        Assert.Contains("SupportsShouldProcess", text);
        Assert.Contains("holds no PrScan.dll", text);
        var csproj = await File.ReadAllTextAsync(Path.Combine(RepoRoot(), "src", "PrScan", "PrScan.csproj"));
        Assert.Contains("<RuntimeIdentifiers>win-x64</RuntimeIdentifiers>", csproj);
        var guide = await File.ReadAllTextAsync(Path.Combine(RepoRoot(), "deploy", "DEPLOY-IIS.md"));
        Assert.Contains("-p:RestoreLockedMode=true", guide);
        Assert.Contains("ALL scanned repositories", guide);
    }

    [Fact]
    public async Task Repositories_page_warns_that_viewers_see_all_scanned_code()
    {
        var page = await File.ReadAllTextAsync(Path.Combine(RepoRoot(), "src", "PrScan", "Pages", "Admin", "Repos", "Index.cshtml"));
        Assert.Contains("Every user with the Viewer role can read the reports, including code lines, of all scanned repositories, whatever their Azure DevOps permissions are.", page);
    }
}
