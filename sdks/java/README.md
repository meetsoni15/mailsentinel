# MailSentinel Java SDK

In-process Java SDK powered by `libmailsentinel` (via JNA).

## Installation from GitHub Packages (Maven)

```xml
<repository>
  <id>github</id>
  <url>https://maven.pkg.github.com/meetsoni15/mailsentinel</url>
</repository>

<dependency>
  <groupId>com.github.meetsoni15</groupId>
  <artifactId>mailsentinel</artifactId>
  <version>0.1.0</version>
</dependency>
```

## Usage

```java
try (Scanner scanner = new Scanner(Map.of("timeout_ms", 5000), null)) {
    JsonNode res = scanner.checkEmail("user@mailinator.com");
    System.out.println(res.path("is_disposable").asBoolean());
}
```
