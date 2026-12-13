using Xunit;

namespace MailSentinel.Tests;

public class ScannerTests
{
    [Fact]
    public void OfflineDisposableEmailCheck()
    {
        using var scanner = new Scanner(new
        {
            timeout_ms = 1000,
            dns_resolver = "127.0.0.1:1",
            dnsbl_zones = Array.Empty<object>()
        });

        Assert.False(string.IsNullOrWhiteSpace(scanner.Version()));
        var res = scanner.CheckEmail("alert@mailinator.com");
        Assert.True(res.GetProperty("syntax_valid").GetBoolean());
        Assert.True(res.GetProperty("is_disposable").GetBoolean());
    }
}
