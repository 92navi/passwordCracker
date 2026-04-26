package com.navi92.passwordCracker.server;

import com.navi92.passwordCracker.server.postgres.DB;
import com.navi92.passwordCracker.server.security.Credentials;
import com.navi92.passwordCracker.server.security.EncodingType;
import com.navi92.passwordCracker.server.security.PasswordEncoder;
import com.navi92.passwordCracker.server.security.PasswordEncoderFactory;

import javax.security.auth.login.CredentialException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

public class ServerAPI implements AutoCloseable {

    private static final ConcurrentHashMap<String, AttemptInfo> attempts = new ConcurrentHashMap<>();

    private final RateLimitConfig rateLimitConfig;

    private final Connection connection;

    private final String table;
    private final EncodingType encodingType;

    public ServerAPI(String table,
                     EncodingType encodingType,
                     RateLimitConfig rateLimitConfig) throws SQLException {
        this.table = table;
        this.encodingType = encodingType;
        this.rateLimitConfig = rateLimitConfig;
        this.connection = DB.connect();
    }

    public boolean attemptLogin(String username, String password)
            throws CredentialException, SQLException {
        if (rateLimitConfig.enabled) {
            long now = System.currentTimeMillis();
            AttemptInfo info = attempts.computeIfAbsent(username, k -> new AttemptInfo());

            synchronized (info) {

                if (info.lockUntil > now) {
                    throw new CredentialException("Account temporarily locked");
                }

                if (now - info.firstAttemptTime > rateLimitConfig.windowMs) {
                    info.attempts = 0;
                    info.firstAttemptTime = now;
                }

                if (info.attempts >= rateLimitConfig.maxAttempts) {
                    info.lockUntil = now + rateLimitConfig.lockTimeMs;
                    throw new CredentialException("Too many attempts. Account locked.");
                }

                info.attempts++;
                info.lastAttemptTime = now;

                try {
                    long delay = rateLimitConfig.baseDelayMs * info.attempts;
                    Thread.sleep(delay);
                } catch (InterruptedException ignored) {
                }
            }
        }

        Credentials expected = this.getPasswordByUsername(username);
        PasswordEncoder encoder = PasswordEncoderFactory.getEncoder(encodingType);

        boolean success = encoder.matches(password, expected);

        if (success) {
            attempts.remove(username);
        }

        return success;
    }

    public long getRetryAfter(String username) {
        return attempts.get(username).lockUntil;
    }

    public List<String> getAccounts() throws SQLException {
        var sql = "SELECT username FROM " + table;

        try (var pstmt = connection.prepareStatement(sql)) {

            var rs = pstmt.executeQuery();

            var usernames = new ArrayList<String>();
            while (rs.next()) {
                usernames.add(rs.getString("username"));
            }
            return usernames;
        }
    }

    public List<Credentials> getDatabaseLeak() throws SQLException {
        var sql = "SELECT username, password, salt FROM " + table;

        try (var pstmt = connection.prepareStatement(sql)) {

            var rs = pstmt.executeQuery();

            var usernames = new ArrayList<Credentials>();
            while (rs.next()) {
                usernames.add(new Credentials(rs.getString("username"), rs.getString("password"), rs.getString("salt")));
            }
            return usernames;
        }
    }

    private Credentials getPasswordByUsername(String username) throws SQLException, CredentialException {
        var sql = "SELECT password, salt FROM " + table + " WHERE username = ?";

        try (var pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, username);
            var rs = pstmt.executeQuery();

            if (rs.next()) {
                return new Credentials(username,
                        rs.getString("password"),
                        rs.getString("salt")
                );
            } else {
                throw new CredentialException("This username doesn't exist");
            }
        }
    }

    @Override
    public void close() throws SQLException {
        connection.close();
    }

    private static class AttemptInfo {
        int attempts;
        long firstAttemptTime;
        long lastAttemptTime;
        long lockUntil;
    }
}