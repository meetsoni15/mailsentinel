use mailsentinel::Scanner;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scanner = Scanner::new(
        r#"{"timeout_ms":1000,"dns_resolver":"127.0.0.1:1","dnsbl_zones":[]}"#,
    )?;
    println!("MailSentinel Rust SDK v{}", Scanner::version());

    for email in [
        "alice.smith@acme.example.com",
        "temp@mailinator.com",
        "security@acme.example.com",
        "dev+ci@gmail.com",
        "invalid-email",
    ] {
        let json = scanner.check_email(email)?;
        println!("{json}");
    }
    Ok(())
}
