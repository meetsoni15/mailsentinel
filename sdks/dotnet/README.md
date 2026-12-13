# MailSentinel .NET (C#) SDK

Zero-dependency .NET 8 SDK using `NativeLibrary` P/Invoke against `libmailsentinel`.

## Installation from GitHub Packages (NuGet)

```sh
dotnet nuget add source --username YOUR_GITHUB_USER --password YOUR_GITHUB_PAT --store-password-in-clear-text --name github "https://nuget.pkg.github.com/meetsoni15/index.json"
dotnet add package MailSentinel --version 0.1.0
```

## Usage

```csharp
using var scanner = new MailSentinel.Scanner(new { timeout_ms = 5000 });
var res = scanner.CheckEmail("user@mailinator.com");
Console.WriteLine(res.GetProperty("is_disposable").GetBoolean());
```
