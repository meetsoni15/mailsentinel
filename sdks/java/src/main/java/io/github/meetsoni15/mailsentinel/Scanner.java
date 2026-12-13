package io.github.meetsoni15.mailsentinel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class Scanner implements AutoCloseable {
    private interface CLib extends Library {
        Pointer ms_version();
        void ms_free_string(Pointer s);
        long ms_scanner_new(String configJson);
        void ms_scanner_free(long handle);
        Pointer ms_check_email(long handle, String email);
        Pointer ms_analyze_email(long handle, String email);
        Pointer ms_check_domain(long handle, String domain);
        Pointer ms_analyze_domain(long handle, String domain);
        Pointer ms_check_ip(long handle, String ip);
        Pointer ms_check_spf(long handle, String domain);
        Pointer ms_check_dkim(long handle, String domain, String selector);
        Pointer ms_check_dmarc(long handle, String domain);
        Pointer ms_check_mx(long handle, String domain);
        Pointer ms_check_reputation(long handle, String target);
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final CLib lib;
    private long handle;

    public Scanner() {
        this(Map.of(), null);
    }

    public Scanner(Map<String, Object> config, String libPath) {
        this.lib = Native.load(resolveLibraryPath(libPath), CLib.class);
        try {
            String cfgJson = MAPPER.writeValueAsString(config == null ? Map.of() : config);
            this.handle = lib.ms_scanner_new(cfgJson);
            if (this.handle == 0) {
                throw new MailSentinelException("INIT_FAILED", "failed to initialize MailSentinel scanner");
            }
        } catch (MailSentinelException e) {
            throw e;
        } catch (Exception e) {
            throw new MailSentinelException("CONFIG_ERROR", e.getMessage());
        }
    }

    private static String resolveLibraryPath(String explicit) {
        if (explicit != null && !explicit.isBlank()) return explicit;
        String env = System.getenv("MAILSENTINEL_LIB_PATH");
        if (env != null && !env.isBlank()) return env;

        String os = System.getProperty("os.name", "").toLowerCase();
        String fname = os.contains("mac") ? "libmailsentinel.dylib"
                : os.contains("win") ? "mailsentinel.dll" : "libmailsentinel.so";

        Path repoBin = Path.of("..", "..", "bin", fname).normalize();
        if (Files.isRegularFile(repoBin)) {
            return repoBin.toAbsolutePath().toString();
        }
        return "mailsentinel";
    }

    private String takeString(Pointer ptr) {
        if (ptr == null) return "";
        try {
            return ptr.getString(0, "UTF-8");
        } finally {
            lib.ms_free_string(ptr);
        }
    }

    private JsonNode unwrap(Pointer ptr) {
        String raw = takeString(ptr);
        try {
            JsonNode root = MAPPER.readTree(raw);
            if (!root.path("ok").asBoolean(false)) {
                JsonNode err = root.path("error");
                throw new MailSentinelException(
                        err.path("code").asText("UNKNOWN_ERROR"),
                        err.path("message").asText("check failed"));
            }
            return root.get("data");
        } catch (MailSentinelException e) {
            throw e;
        } catch (Exception e) {
            throw new MailSentinelException("DECODE_ERROR", e.getMessage());
        }
    }

    public String version() {
        return takeString(lib.ms_version());
    }

    public JsonNode checkEmail(String email) { return unwrap(lib.ms_check_email(handle, email)); }
    public JsonNode analyzeEmail(String email) { return unwrap(lib.ms_analyze_email(handle, email)); }
    public JsonNode checkDomain(String domain) { return unwrap(lib.ms_check_domain(handle, domain)); }
    public JsonNode analyzeDomain(String domain) { return unwrap(lib.ms_analyze_domain(handle, domain)); }
    public JsonNode checkIP(String ip) { return unwrap(lib.ms_check_ip(handle, ip)); }
    public JsonNode checkSPF(String domain) { return unwrap(lib.ms_check_spf(handle, domain)); }
    public JsonNode checkDKIM(String domain, String selector) { return unwrap(lib.ms_check_dkim(handle, domain, selector)); }
    public JsonNode checkDMARC(String domain) { return unwrap(lib.ms_check_dmarc(handle, domain)); }
    public JsonNode checkMX(String domain) { return unwrap(lib.ms_check_mx(handle, domain)); }
    public JsonNode checkReputation(String target) { return unwrap(lib.ms_check_reputation(handle, target)); }

    @Override
    public void close() {
        if (handle != 0) {
            lib.ms_scanner_free(handle);
            handle = 0;
        }
    }
}
