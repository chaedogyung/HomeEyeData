package com.homeeyedata.security;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecureIdGeneratorTest {

    private static final Pattern HEX_32 = Pattern.compile("^[0-9a-f]{32}$");

    @Test
    void generatedIdsHaveFixedLengthPrefixAndHighEntropy() {
        String userId = SecureIdGenerator.newUserId();
        String devicePk = SecureIdGenerator.newDevicePk();
        String logId = SecureIdGenerator.newAccessLogId();
        String rtkId = SecureIdGenerator.newRefreshTokenId();

        assertEquals(36, userId.length());
        assertEquals(36, devicePk.length());
        assertEquals(36, logId.length());
        assertEquals(36, rtkId.length());

        assertTrue(userId.startsWith("usr_") && HEX_32.matcher(userId.substring(4)).matches());
        assertTrue(devicePk.startsWith("dev_") && HEX_32.matcher(devicePk.substring(4)).matches());
        assertTrue(logId.startsWith("log_") && HEX_32.matcher(logId.substring(4)).matches());
        assertTrue(rtkId.startsWith("rtk_") && HEX_32.matcher(rtkId.substring(4)).matches());

        Set<String> unique = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            unique.add(SecureIdGenerator.newUserId());
        }
        assertEquals(1000, unique.size());
    }
}
