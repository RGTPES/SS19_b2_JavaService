package com.example.demo.ss19_b2_javaservice;

import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.logging.Logger;

public class InsecureTokenService {
    private static final Logger LOGGER = Logger.getLogger(InsecureTokenService.class.getName());
    private static final String JWT_SECRET_ENV_NAME = "JWT_SECRET_KEY";
    private static final int MIN_SECRET_KEY_BYTES = 32;
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private final SecretKey signingKey;
    private final Clock clock;

    public InsecureTokenService() {
        this(System.getenv(JWT_SECRET_ENV_NAME), Clock.systemUTC());
    }

    InsecureTokenService(String secretKey, Clock clock) {
        this.signingKey = createSigningKey(secretKey);
        this.clock = clock;
    }

    private static SecretKey createSigningKey(String secretKey) {
        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalStateException("Missing environment variable: " + JWT_SECRET_ENV_NAME);
        }

        byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < MIN_SECRET_KEY_BYTES) {
            throw new IllegalStateException(JWT_SECRET_ENV_NAME + " must be at least "
                    + MIN_SECRET_KEY_BYTES + " bytes for HS256");
        }

        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateAccessToken(String username) {
        Instant now = clock.instant();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);

        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(signingKey, SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(signingKey)
                    .setClock(() -> Date.from(clock.instant()))
                    .build()
                    .parseClaimsJws(token);
            return true;
        } catch (JwtException | IllegalArgumentException e) {
            LOGGER.warning("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public Date getExpiration(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(signingKey)
                .setClock(() -> Date.from(clock.instant()))
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getExpiration();
    }

    public Date getIssuedAt(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(signingKey)
                .setClock(() -> Date.from(clock.instant()))
                .build()
                .parseClaimsJws(token)
                .getBody()
                .getIssuedAt();
    }

    private static String generateForgedToken(String username, String attackerSecretKey, Instant now) {
        SecretKey attackerKey = Keys.hmacShaKeyFor(attackerSecretKey.getBytes(StandardCharsets.UTF_8));
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);

        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();
    }

    public static void main(String[] args) {
        String secretKey = System.getenv(JWT_SECRET_ENV_NAME);
        MutableClock demoClock = new MutableClock(Instant.now(), ZoneOffset.UTC);
        InsecureTokenService service = new InsecureTokenService(secretKey, demoClock);

        String validToken = service.generateAccessToken("testUser");
        Date issuedAt = service.getIssuedAt(validToken);
        Date expiresAt = service.getExpiration(validToken);
        long tokenLifetimeMinutes = Duration.between(issuedAt.toInstant(), expiresAt.toInstant()).toMinutes();

        System.out.println("Valid Token: " + validToken);
        System.out.println("Valid Token status: " + service.validateToken(validToken));
        System.out.println("Access Token lifetime in minutes: " + tokenLifetimeMinutes);
        System.out.println("Access Token expires at: " + expiresAt);

        System.out.println("\n--- Attacker attempts ---");
        String badSecretKey = "WrongSecretKeyUsedByAttacker1234567890";
        String forgedToken = generateForgedToken("admin", badSecretKey, demoClock.instant());
        System.out.println("Forged Admin Token: " + forgedToken);
        System.out.println("Forged Token status: " + service.validateToken(forgedToken));

        System.out.println("\n--- Expiration proof ---");
        demoClock.advance(Duration.ofMinutes(14).plusSeconds(59));
        System.out.println("Valid token after 14m59s: " + service.validateToken(validToken));

        demoClock.advance(Duration.ofSeconds(2));
        System.out.println("Valid token after more than 15 minutes: " + service.validateToken(validToken));
    }

    private static final class MutableClock extends Clock {
        private Instant currentInstant;
        private final ZoneId zone;

        private MutableClock(Instant currentInstant, ZoneId zone) {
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
            return new MutableClock(currentInstant, zone);
        }

        @Override
        public Instant instant() {
            return currentInstant;
        }
    }
}
