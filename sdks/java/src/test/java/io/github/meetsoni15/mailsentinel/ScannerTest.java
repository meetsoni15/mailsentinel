package io.github.meetsoni15.mailsentinel;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ScannerTest {
    @Test
    void offlineDisposableEmailCheck() {
        Map<String, Object> cfg = Map.of(
                "timeout_ms", 1000,
                "dns_resolver", "127.0.0.1:1",
                "dnsbl_zones", List.of()
        );
        try (Scanner scanner = new Scanner(cfg, null)) {
            assertFalse(scanner.version().isBlank());
            JsonNode res = scanner.checkEmail("alert@mailinator.com");
            assertTrue(res.path("syntax_valid").asBoolean());
            assertTrue(res.path("is_disposable").asBoolean());
        }
    }
}
