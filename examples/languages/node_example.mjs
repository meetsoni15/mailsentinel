import { Scanner } from "../../sdks/node/src/index.mjs";

const TEST_EMAILS = [
  "alice.smith@acme.example.com",
  "temp@mailinator.com",
  "security@acme.example.com",
  "dev+ci@gmail.com",
  "billing@gmai1.com",
  "login@gmaіl.com",
  "invalid-email",
];

const scanner = new Scanner({
  timeout_ms: 1000,
  dns_resolver: "127.0.0.1:1",
  dnsbl_zones: [],
});

try {
  console.log(`MailSentinel Node.js SDK v${scanner.version()}`);
  for (const email of TEST_EMAILS) {
    const res = scanner.checkEmail(email);
    console.log(
      JSON.stringify({
        email: res.email,
        syntax_valid: res.syntax_valid,
        disposable: res.is_disposable,
        role_based: res.is_role_based,
        free_provider: res.is_free_provider,
        plus_address: res.has_plus_address,
        homoglyphs: (res.homoglyphs || []).length,
        similar_domains: (res.similar_domains || []).length,
        score: res.score.value,
      })
    );
  }
} finally {
  scanner.close();
}
