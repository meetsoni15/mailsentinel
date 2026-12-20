import com.fasterxml.jackson.databind.JsonNode;
import io.github.meetsoni15.mailsentinel.Scanner;
import java.util.List;
import java.util.Map;

public class Example {
    public static void main(String[] args) {
        Map<String, Object> cfg = Map.of(
            "timeout_ms", 1000,
            "dns_resolver", "127.0.0.1:1",
            "dnsbl_zones", List.of()
        );
        try (Scanner scanner = new Scanner(cfg, null)) {
            System.out.println("MailSentinel Java SDK v" + scanner.version());
            for (String email : List.of(
                "alice.smith@acme.example.com",
                "temp@mailinator.com",
                "security@acme.example.com",
                "invalid-email"
            )) {
                JsonNode res = scanner.checkEmail(email);
                System.out.printf("%s -> syntax=%s disposable=%s role=%s score=%.1f%n",
                    email,
                    res.path("syntax_valid").asBoolean(),
                    res.path("is_disposable").asBoolean(),
                    res.path("is_role_based").asBoolean(),
                    res.path("score").path("value").asDouble());
            }
        }
    }
}
