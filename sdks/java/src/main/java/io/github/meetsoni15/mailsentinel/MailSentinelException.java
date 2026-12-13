package io.github.meetsoni15.mailsentinel;

public class MailSentinelException extends RuntimeException {
    private final String code;

    public MailSentinelException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
