package io.zasp.firewall;

import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Immutable verdict returned by {@code zasp-core} through {@code libzasp_ffi}.
 */
public final class Verdict {
    public enum Action {
        ALLOW,
        MONITOR,
        REDACT,
        BLOCK
    }

    private static final Verdict ALLOW_SINGLETON = new Verdict(Action.ALLOW, null, null);

    private final Action action;
    private final String ruleId;
    private final String redactedText;

    public Verdict(Action action, String ruleId, String redactedText) {
        this.action = Objects.requireNonNull(action, "action");
        this.ruleId = ruleId;
        this.redactedText = redactedText;
    }

    public static Verdict allow() {
        return ALLOW_SINGLETON;
    }

    public Action getAction() {
        return action;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getRedactedText() {
        return redactedText;
    }

    public boolean isBlocked() {
        return action == Action.BLOCK;
    }

    public boolean isRedacted() {
        return action == Action.REDACT;
    }

    /**
     * Parse the compact verdict JSON object emitted by {@code zasp-ffi}.
     * Fails open ({@link #allow()}) on null or malformed input.
     */
    public static Verdict fromJson(String json) {
        if (json == null || json.isBlank()) {
            return ALLOW_SINGLETON;
        }
        String rawAction = extractJsonStringField(json, "action");
        if (rawAction == null) {
            return ALLOW_SINGLETON;
        }
        Action parsedAction = switch (rawAction.toLowerCase(Locale.ROOT)) {
            case "block" -> Action.BLOCK;
            case "redact" -> Action.REDACT;
            case "monitor" -> Action.MONITOR;
            default -> Action.ALLOW;
        };
        String ruleId = extractJsonStringField(json, "rule_id");
        String redactedText = extractJsonStringField(json, "redacted_text");
        if (parsedAction == Action.ALLOW && ruleId == null && redactedText == null) {
            return ALLOW_SINGLETON;
        }
        return new Verdict(parsedAction, ruleId, redactedText);
    }

    /**
     * Encode a list of strings as a compact UTF-8 JSON array for FFI transport.
     */
    static String encodeStringArray(List<String> values) {
        if (values == null || values.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder(values.size() * 16 + 2);
        sb.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            appendJsonString(sb, values.get(i) == null ? "" : values.get(i));
        }
        sb.append(']');
        return sb.toString();
    }

    static void appendJsonString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static String extractJsonStringField(String json, String field) {
        String keyToken = "\"" + field + "\"";
        int idx = 0;
        while (idx < json.length()) {
            int pos = json.indexOf(keyToken, idx);
            if (pos < 0) {
                return null;
            }
            int colon = skipWhitespace(json, pos + keyToken.length());
            if (colon >= json.length() || json.charAt(colon) != ':') {
                idx = pos + keyToken.length();
                continue;
            }
            int valStart = skipWhitespace(json, colon + 1);
            if (valStart >= json.length()) {
                return null;
            }
            if (json.charAt(valStart) != '"') {
                return null;
            }
            return decodeJsonString(json, valStart + 1);
        }
        return null;
    }

    private static int skipWhitespace(String s, int i) {
        int pos = i;
        while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) {
            pos++;
        }
        return pos;
    }

    private static String decodeJsonString(String s, int start) {
        StringBuilder out = new StringBuilder();
        int i = start;
        while (i < s.length()) {
            char ch = s.charAt(i);
            if (ch == '"') {
                return out.toString();
            }
            if (ch == '\\' && i + 1 < s.length()) {
                char esc = s.charAt(i + 1);
                i += 2;
                switch (esc) {
                    case '"' -> out.append('"');
                    case '\\' -> out.append('\\');
                    case '/' -> out.append('/');
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    case 'n' -> out.append('\n');
                    case 'r' -> out.append('\r');
                    case 't' -> out.append('\t');
                    case 'u' -> {
                        if (i + 4 <= s.length()) {
                            String hex = s.substring(i, i + 4);
                            out.append((char) Integer.parseInt(hex, 16));
                            i += 4;
                        }
                    }
                    default -> out.append(esc);
                }
            } else {
                out.append(ch);
                i++;
            }
        }
        return null;
    }

    @Override
    public String toString() {
        return "Verdict{action=" + action
                + ", ruleId=" + ruleId
                + ", redacted=" + (redactedText != null)
                + "}";
    }
}
