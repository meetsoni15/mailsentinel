using System.Runtime.InteropServices;
using System.Text.Json;

namespace MailSentinel;

public sealed class MailSentinelException : Exception
{
    public string Code { get; }

    public MailSentinelException(string code, string message) : base($"{code}: {message}")
    {
        Code = code;
    }
}

public sealed class Scanner : IDisposable
{
    private const string LibName = "mailsentinel";
    private ulong _handle;

    static Scanner()
    {
        NativeLibrary.SetDllImportResolver(typeof(Scanner).Assembly, (name, assembly, path) =>
        {
            if (name != LibName) return IntPtr.Zero;
            var env = Environment.GetEnvironmentVariable("MAILSENTINEL_LIB_PATH");
            if (!string.IsNullOrWhiteSpace(env) && NativeLibrary.TryLoad(env, out var envLib))
                return envLib;

            var fname = OperatingSystem.IsMacOS() ? "libmailsentinel.dylib"
                : OperatingSystem.IsWindows() ? "mailsentinel.dll"
                : "libmailsentinel.so";

            var rid = RuntimeInformation.RuntimeIdentifier;
            var ridCandidate = Path.Combine(AppContext.BaseDirectory, "runtimes", rid, "native", fname);
            if (File.Exists(ridCandidate) && NativeLibrary.TryLoad(ridCandidate, out var ridLib))
                return ridLib;

            var repoCandidate = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "bin", fname));
            if (File.Exists(repoCandidate) && NativeLibrary.TryLoad(repoCandidate, out var repoLib))
                return repoLib;

            return IntPtr.Zero;
        });
    }

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_version();

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void ms_free_string(IntPtr s);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern ulong ms_scanner_new([MarshalAs(UnmanagedType.LPUTF8Str)] string configJson);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void ms_scanner_free(ulong handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_email(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string email);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_analyze_email(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string email);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_domain(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string domain);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_analyze_domain(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string domain);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_ip(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string ip);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_spf(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string domain);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_dkim(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string domain, [MarshalAs(UnmanagedType.LPUTF8Str)] string selector);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_dmarc(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string domain);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_mx(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string domain);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr ms_check_reputation(ulong handle, [MarshalAs(UnmanagedType.LPUTF8Str)] string target);

    public Scanner(object? config = null)
    {
        var cfg = config is string s ? s : JsonSerializer.Serialize(config ?? new { });
        _handle = ms_scanner_new(cfg);
        if (_handle == 0)
            throw new MailSentinelException("INIT_FAILED", "failed to initialize MailSentinel scanner");
    }

    public string Version() => TakeString(ms_version());

    public JsonElement CheckEmail(string email) => Unwrap(ms_check_email(_handle, email));
    public JsonElement AnalyzeEmail(string email) => Unwrap(ms_analyze_email(_handle, email));
    public JsonElement CheckDomain(string domain) => Unwrap(ms_check_domain(_handle, domain));
    public JsonElement AnalyzeDomain(string domain) => Unwrap(ms_analyze_domain(_handle, domain));
    public JsonElement CheckIP(string ip) => Unwrap(ms_check_ip(_handle, ip));
    public JsonElement CheckSPF(string domain) => Unwrap(ms_check_spf(_handle, domain));
    public JsonElement CheckDKIM(string domain, string selector) => Unwrap(ms_check_dkim(_handle, domain, selector));
    public JsonElement CheckDMARC(string domain) => Unwrap(ms_check_dmarc(_handle, domain));
    public JsonElement CheckMX(string domain) => Unwrap(ms_check_mx(_handle, domain));
    public JsonElement CheckReputation(string target) => Unwrap(ms_check_reputation(_handle, target));

    private static string TakeString(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return string.Empty;
        try
        {
            return Marshal.PtrToStringUTF8(ptr) ?? string.Empty;
        }
        finally
        {
            ms_free_string(ptr);
        }
    }

    private static JsonElement Unwrap(IntPtr ptr)
    {
        var raw = TakeString(ptr);
        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        if (!root.TryGetProperty("ok", out var okProp) || !okProp.GetBoolean())
        {
            var err = root.TryGetProperty("error", out var errProp) ? errProp : default;
            var code = err.ValueKind == JsonValueKind.Object && err.TryGetProperty("code", out var c) ? c.GetString() ?? "UNKNOWN_ERROR" : "UNKNOWN_ERROR";
            var msg = err.ValueKind == JsonValueKind.Object && err.TryGetProperty("message", out var m) ? m.GetString() ?? "check failed" : "check failed";
            throw new MailSentinelException(code, msg);
        }
        return root.GetProperty("data").Clone();
    }

    public void Dispose()
    {
        if (_handle != 0)
        {
            ms_scanner_free(_handle);
            _handle = 0;
        }
    }
}
