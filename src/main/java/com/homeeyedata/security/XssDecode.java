package com.homeeyedata.security;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * XSS(Cross-Site Scripting) 스크립트 공격 방어 유틸리티입니다.
 *
 * <p>HTML 엔티티(&amp;lt;, &amp;#60;, &amp;#x3C; 등) 및 이중 인코딩 우회 문자열을 먼저 디코딩한 뒤
 * 악성 스크립트/태그/이벤트 핸들러/위험 URI 스킴을 제거하여 DB 저장 단계에서 Stored XSS 를 차단합니다.</p>
 */
public final class XssDecode {

    private static final int MAX_DECODE_PASSES = 3;

    private static final Pattern NUMERIC_ENTITY_PATTERN =
            Pattern.compile("&#(?:x([0-9a-fA-F]{1,6})|([0-9]{1,7}));?");

    private static final Pattern[] DANGEROUS_BLOCK_PATTERNS = new Pattern[]{
            Pattern.compile("<\\s*script\\b[^>]*>[\\s\\S]*?<\\s*/\\s*script\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*iframe\\b[^>]*>[\\s\\S]*?<\\s*/\\s*iframe\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*object\\b[^>]*>[\\s\\S]*?<\\s*/\\s*object\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*embed\\b[^>]*>[\\s\\S]*?<\\s*/\\s*embed\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*applet\\b[^>]*>[\\s\\S]*?<\\s*/\\s*applet\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*style\\b[^>]*>[\\s\\S]*?<\\s*/\\s*style\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*svg\\b[^>]*>[\\s\\S]*?<\\s*/\\s*svg\\s*>", Pattern.CASE_INSENSITIVE),
            Pattern.compile("<\\s*math\\b[^>]*>[\\s\\S]*?<\\s*/\\s*math\\s*>", Pattern.CASE_INSENSITIVE)
    };

    private static final Pattern HTML_TAG_PATTERN =
            Pattern.compile("<\\s*/?\\s*[a-zA-Z!/?][^>]*>");

    private static final Pattern[] DANGEROUS_EXPR_PATTERNS = new Pattern[]{
            Pattern.compile("j\\s*a\\s*v\\s*a\\s*s\\s*c\\s*r\\s*i\\s*p\\s*t\\s*:", Pattern.CASE_INSENSITIVE),
            Pattern.compile("v\\s*b\\s*s\\s*c\\s*r\\s*i\\s*p\\s*t\\s*:", Pattern.CASE_INSENSITIVE),
            Pattern.compile("l\\s*i\\s*v\\s*e\\s*s\\s*c\\s*r\\s*i\\s*p\\s*t\\s*:", Pattern.CASE_INSENSITIVE),
            Pattern.compile("d\\s*a\\s*t\\s*a\\s*:\\s*(?:text/html|application/xhtml|image/svg\\+xml)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("e\\s*x\\s*p\\s*r\\s*e\\s*s\\s*s\\s*i\\s*o\\s*n\\s*\\([^)]*\\)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\beval\\s*\\([^)]*\\)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\bon[a-z]{2,20}\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s>]+)", Pattern.CASE_INSENSITIVE)
    };

    private static final Pattern CONTROL_CHAR_PATTERN =
            Pattern.compile("[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F]");

    private static final Pattern URL_ENCODED_XSS_HINT =
            Pattern.compile("%(?:3c|3e|22|27|00)", Pattern.CASE_INSENSITIVE);

    private XssDecode() {
    }

    /**
     * 입력값에서 인코딩 우회 문자열을 디코딩한 뒤 모든 XSS 위험 요소를 제거합니다.
     */
    public static String cleanXss(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }

        String cleaned = removeControlChars(value);
        cleaned = decodeEvasionLayers(cleaned);
        cleaned = removeControlChars(cleaned);

        for (Pattern pattern : DANGEROUS_BLOCK_PATTERNS) {
            cleaned = pattern.matcher(cleaned).replaceAll("");
        }

        cleaned = HTML_TAG_PATTERN.matcher(cleaned).replaceAll("");

        for (Pattern pattern : DANGEROUS_EXPR_PATTERNS) {
            cleaned = pattern.matcher(cleaned).replaceAll("");
        }

        cleaned = cleaned.replace("<", "").replace(">", "");

        return cleaned.trim();
    }

    /**
     * 저장/조회 문자열을 안전하게 디코딩하면서 XSS 공격 요소를 제거합니다.
     */
    public static String decodeSafe(String value) {
        return cleanXss(value);
    }

    /**
     * HTML 컨텍스트 출력용 표준 HTML 엔티티 인코딩입니다.
     */
    public static String encode(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        StringBuilder sb = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                case '/' -> sb.append("&#47;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * HTML 엔티티(&amp;lt;, &amp;gt;, &amp;quot;, &amp;#39;, &amp;amp;, 숫자/16진수 엔티티)를 디코딩합니다.
     */
    public static String decodeHtmlEntities(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            String decoded = decodeHtmlEntitiesOnce(current);
            if (decoded.equals(current)) {
                break;
            }
            current = decoded;
        }
        return current;
    }

    /**
     * 입력 문자열에 XSS 공격 패턴(인코딩 우회 포함)이 포함되어 있는지 검사합니다.
     */
    public static boolean containsXss(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        String candidate = removeControlChars(decodeEvasionLayers(value));
        for (Pattern pattern : DANGEROUS_BLOCK_PATTERNS) {
            if (pattern.matcher(candidate).find()) {
                return true;
            }
        }
        if (HTML_TAG_PATTERN.matcher(candidate).find()) {
            return true;
        }
        for (Pattern pattern : DANGEROUS_EXPR_PATTERNS) {
            if (pattern.matcher(candidate).find()) {
                return true;
            }
        }
        return candidate.indexOf('<') >= 0 || candidate.indexOf('>') >= 0;
    }

    private static String removeControlChars(String value) {
        return CONTROL_CHAR_PATTERN.matcher(value).replaceAll("");
    }

    private static String decodeEvasionLayers(String value) {
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            String next = decodeHtmlEntitiesOnce(current);
            if (URL_ENCODED_XSS_HINT.matcher(next).find()) {
                try {
                    next = URLDecoder.decode(next.replace("+", "%2B"), StandardCharsets.UTF_8);
                } catch (IllegalArgumentException ignored) {
                }
            }
            if (next.equals(current)) {
                break;
            }
            current = next;
        }
        return current;
    }

    private static String decodeHtmlEntitiesOnce(String input) {
        if (input.indexOf('&') < 0) {
            return input;
        }

        Matcher matcher = NUMERIC_ENTITY_PATTERN.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (matcher.find()) {
            String hex = matcher.group(1);
            String dec = matcher.group(2);
            try {
                int codePoint = (hex != null)
                        ? Integer.parseInt(hex, 16)
                        : Integer.parseInt(dec, 10);
                if (codePoint > 0 && Character.isValidCodePoint(codePoint)) {
                    matcher.appendReplacement(sb, Matcher.quoteReplacement(new String(Character.toChars(codePoint))));
                } else {
                    matcher.appendReplacement(sb, "");
                }
            } catch (NumberFormatException e) {
                matcher.appendReplacement(sb, Matcher.quoteReplacement(matcher.group(0)));
            }
        }
        matcher.appendTail(sb);

        return sb.toString()
                .replace("&lt;", "<")
                .replace("&LT;", "<")
                .replace("&gt;", ">")
                .replace("&GT;", ">")
                .replace("&quot;", "\"")
                .replace("&QUOT;", "\"")
                .replace("&apos;", "'")
                .replace("&sol;", "/")
                .replace("&amp;", "&")
                .replace("&AMP;", "&");
    }
}
