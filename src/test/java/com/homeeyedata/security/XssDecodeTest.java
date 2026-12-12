package com.homeeyedata.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * HomeEyeData 데이터 API 계층의 {@link XssDecode} XSS 방어 유틸리티 단위 테스트입니다.
 */
class XssDecodeTest {

    /** 직접 스크립트 태그 및 HTML 엔티티/이중 인코딩/URL 인코딩 우회 공격 차단 검증 */
    @Test
    void stripsDirectAndEncodedXssPayloads() {
        assertEquals("", XssDecode.cleanXss("<script>alert('xss')</script>"));
        assertEquals("안방 CCTV", XssDecode.cleanXss("<iframe src='evil'></iframe>안방 CCTV"));
        assertEquals("", XssDecode.cleanXss("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assertEquals("", XssDecode.cleanXss("&#60;img src=x onerror=alert(1)&#62;"));
        assertEquals("", XssDecode.cleanXss("&amp;lt;script&amp;gt;alert(1)&amp;lt;/script&amp;gt;"));
        assertTrue(XssDecode.containsXss("%3Cscript%3Ealert(1)%3C/script%3E"));
    }

    /** 정상 한글 기기명·괄호·안전한 엔티티(&amp;)의 원형 보존 및 안전한 디코딩 검증 */
    @Test
    void preservesNormalKoreanAndSafeDecoding() {
        assertEquals("거실 카메라 (1층)", XssDecode.cleanXss("거실 카메라 (1층)"));
        assertEquals("거실 & 현관", XssDecode.decodeSafe("거실 &amp; 현관"));
        assertFalse(XssDecode.containsXss("우리집 CCTV 1호"));
    }
}
