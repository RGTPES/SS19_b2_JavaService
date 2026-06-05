package com.example.demo.ss19_b2_javaservice;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InsecureTokenServiceTests {
    private static final String TEST_SECRET_KEY = "TestSecretKeyWithAtLeastThirtyTwoBytes123";
    private static final String ATTACKER_SECRET_KEY = "DifferentAttackerSecretKeyWith32Bytes123";

    @Test
    void rejectsForgedTokenSignedWithDifferentSecretKey() {
        Clock fixedClock = Clock.fixed(Instant.parse("2026-06-04T00:00:00Z"), ZoneOffset.UTC);
        InsecureTokenService service = new InsecureTokenService(TEST_SECRET_KEY, fixedClock);
        InsecureTokenService attackerService = new InsecureTokenService(ATTACKER_SECRET_KEY, fixedClock);

        String forgedToken = attackerService.generateAccessToken("admin");

        assertFalse(service.validateToken(forgedToken));
    }

    @Test
    void validAccessTokenExpiresAfterFifteenMinutes() {
        AdjustableClock clock = new AdjustableClock(Instant.parse("2026-06-04T00:00:00Z"), ZoneOffset.UTC);
        InsecureTokenService service = new InsecureTokenService(TEST_SECRET_KEY, clock);

        String validToken = service.generateAccessToken("testUser");
        long lifetimeMinutes = Duration.between(
                service.getIssuedAt(validToken).toInstant(),
                service.getExpiration(validToken).toInstant()
        ).toMinutes();

        assertEquals(15, lifetimeMinutes);
        assertTrue(service.validateToken(validToken));

        clock.advance(Duration.ofMinutes(14).plusSeconds(59));
        assertTrue(service.validateToken(validToken));

        clock.advance(Duration.ofSeconds(2));
        assertFalse(service.validateToken(validToken));
    }

    private static final class AdjustableClock extends Clock {
        private Instant currentInstant;
        private final ZoneId zone;

        private AdjustableClock(Instant currentInstant, ZoneId zone) {
            this.currentInstant = currentInstant;
            this.zone = zone;
        }

        private void advance(Duration duration) {
            currentInstant = currentInstant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return zone;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return new AdjustableClock(currentInstant, zone);
        }

        @Override
        public Instant instant() {
            return currentInstant;
        }
    }
}
