using MailSentinel;

using var scanner = new Scanner(new
{
    timeout_ms = 1000,
    dns_resolver = "127.0.0.1:1",
    dnsbl_zones = Array.Empty<object>()
});

Console.WriteLine($"MailSentinel .NET SDK v{scanner.Version()}");

foreach (var email in new[]
{
    "alice.smith@acme.example.com",
    "temp@mailinator.com",
    "security@acme.example.com",
    "invalid-email"
})
{
    var res = scanner.CheckEmail(email);
    Console.WriteLine(
        $"{email} -> syntax={res.GetProperty("syntax_valid").GetBoolean()} " +
        $"disposable={res.GetProperty("is_disposable").GetBoolean()} " +
        $"score={res.GetProperty("score").GetProperty("value").GetDouble():F1}");
}
