package com.navi92.passwordCracker;

import com.navi92.passwordCracker.attack.AttackExecutor;
import com.navi92.passwordCracker.attack.Charset;
import com.navi92.passwordCracker.attack.HashAttack;
import com.navi92.passwordCracker.attack.ServerAttack;
import com.navi92.passwordCracker.attack.generators.BruteForceGenerator;
import com.navi92.passwordCracker.attack.generators.DictionaryGenerator;
import com.navi92.passwordCracker.attack.generators.HybridGenerator;
import com.navi92.passwordCracker.attack.generators.PasswordGenerator;
import com.navi92.passwordCracker.attack.util.DictionaryLoader;
import com.navi92.passwordCracker.server.RateLimitConfig;
import com.navi92.passwordCracker.server.ServerAPI;
import com.navi92.passwordCracker.server.security.Credentials;
import com.navi92.passwordCracker.server.security.EncodingType;
import com.navi92.passwordCracker.server.security.PasswordEncoderFactory;
import com.navi92.passwordCracker.stat.StatManager;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Scanner;

public class Main {

    private static final Scanner scanner = new Scanner(System.in);

    static void main() {
        java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Europe/Kyiv"));

        printHeader();

        boolean running = true;
        while (running) {

            // Step 1: mode
            printModeMenu();
            int modeChoice = readInt("Select mode: ");
            if (modeChoice == 0) {
                IO.println("Exiting...");
                break;
            }
            boolean bulk = switch (modeChoice) {
                case 1 -> false;
                case 2 -> true;
                default -> {
                    IO.println("Invalid choice, defaulting to single.");
                    yield false;
                }
            };

            // Step 2: attack type
            printAttackTypeMenu();
            int attackChoice = readInt("Select attack type: ");
            if (attackChoice == 0) continue;
            boolean isHash = switch (attackChoice) {
                case 1 -> false;
                case 2 -> true;
                default -> {
                    IO.println("Invalid choice, defaulting to server.");
                    yield false;
                }
            };

            // Step 3: target input
            if (isHash) {
                if (bulk) runBulkHashAttack();
                else runSingleHashAttack();
            } else {
                if (bulk) runBulkServerAttack();
                else runSingleServerAttack();
            }
        }
    }

    // -------------------------------------------------------------------------
    // Attack runners
    // -------------------------------------------------------------------------

    private static void runSingleServerAttack() {
        String table = readString("\nTable name: ");
        EncodingType encoding = readEncodingType();
        String username = readString("\nUsername: ");
        PasswordGenerator generator = readGenerator(null);

        ServerAttack attack = new ServerAttack(generator);
        try (ServerAPI api = new ServerAPI(table, encoding, RateLimitConfig.disabled())) {
            IO.println("\nStarting single server attack...\n");
            String result = attack.crackUser(api, username);
            IO.println(result != null
                    ? "Cracked: username=" + username + " password=" + result
                    : "Failed to crack user " + username);
            exportStats(attack.getStatManager());
        } catch (SQLException e) {
            IO.println("SQL error: " + e.getMessage());
        }
    }

    private static void runBulkServerAttack() {
        String table = readString("\nTable name: ");
        EncodingType encoding = readEncodingType();
        RateLimitConfig rateLimit = readRateLimitConfig();
        PasswordGenerator generator = readGenerator(null);

        ServerAttack attack = new ServerAttack(generator);
        try (ServerAPI api = new ServerAPI(table, encoding, rateLimit)) {
            IO.println("\nStarting bulk server attack...\n");
            IO.println(attack.execute(api).toString());
            exportStats(attack.getStatManager());
        } catch (SQLException e) {
            IO.println("SQL error: " + e.getMessage());
        }
    }

    private static void runSingleHashAttack() {
        EncodingType encoding = readEncodingType();
        String password = readString("\nPassword (hash): ");
        String salt = readString("Salt (leave blank if none): ");

        Credentials credentials = salt.isBlank()
                ? new Credentials("target", password)
                : new Credentials("target", password, salt);

        boolean concurrent = readBoolean("Use concurrent attack? (y/n): ");
        AttackExecutor executor = concurrent ? new AttackExecutor() : null;
        PasswordGenerator generator = readGenerator(executor);

        HashAttack attack = new HashAttack(generator, PasswordEncoderFactory.getEncoder(encoding));
        IO.println("\nStarting single hash attack...\n");
        try {
            String result = attack.crackHash(credentials);
            IO.println(result != null ? "Cracked: " + result : "Failed to crack password.");
            exportStats(attack.getStatManager());
        } finally {
            if (executor != null) executor.shutdown();
        }
    }

    private static void runBulkHashAttack() {
        String table = readString("\nTable name: ");
        EncodingType encoding = readEncodingType();

        boolean concurrent = readBoolean("Use concurrent attack? (y/n): ");
        AttackExecutor executor = concurrent ? new AttackExecutor() : null;
        PasswordGenerator generator = readGenerator(executor);

        HashAttack attack = new HashAttack(generator, PasswordEncoderFactory.getEncoder(encoding));
        try (ServerAPI api = new ServerAPI(table, encoding, RateLimitConfig.disabled())) {
            IO.println("\nStarting bulk hash attack...\n");
            IO.println(attack.execute(api.getDatabaseLeak()).toString());
            exportStats(attack.getStatManager());
        } catch (SQLException e) {
            IO.println("SQL error: " + e.getMessage());
        } finally {
            if (executor != null) executor.shutdown();
        }
    }

    // -------------------------------------------------------------------------
    // Input helpers
    // -------------------------------------------------------------------------

    private static PasswordGenerator readGenerator(AttackExecutor executor) {
        printGeneratorMenu();
        int choice = readInt("Select generator: ");
        return switch (choice) {
            case 1 -> {
                Charset charset = readCharset();
                int maxLength = readInt("Max password length: ");
                yield new BruteForceGenerator(charset, maxLength, executor);
            }
            case 2 -> {
                String path = readString("Dictionary file path: ");
                yield new DictionaryGenerator(new DictionaryLoader(Path.of(path)), executor);
            }
            case 3 -> {
                String path = readString("Dictionary file path: ");
                DictionaryLoader loader = new DictionaryLoader(Path.of(path));
                Charset charset = readCharset();
                int maxLength = readInt("Max brute-force suffix length: ");
                yield new HybridGenerator(loader, charset, maxLength, executor);
            }
            default -> {
                IO.println("Invalid choice, defaulting to BruteForce FULL length 3.");
                yield new BruteForceGenerator(Charset.FULL, 3, executor);
            }
        };
    }

    private static EncodingType readEncodingType() {
        printEncodingMenu();
        int choice = readInt("Select encoding: ");
        return switch (choice) {
            case 1 -> EncodingType.PLAIN;
            case 2 -> EncodingType.SHA256;
            case 3 -> EncodingType.SHA256_SALT;
            case 4 -> EncodingType.BCRYPT;
            default -> {
                IO.println("Invalid choice, defaulting to PLAIN.");
                yield EncodingType.PLAIN;
            }
        };
    }

    private static Charset readCharset() {
        printCharsetMenu();
        int choice = readInt("Select charset: ");
        return switch (choice) {
            case 1 -> Charset.DECIMAL;
            case 2 -> Charset.ALPHABETICAL;
            case 3 -> Charset.ALPHABETICAL_LOWER;
            case 4 -> Charset.ALPHABETICAL_UPPER;
            case 5 -> Charset.SYMBOL;
            case 6 -> Charset.FULL;
            default -> {
                IO.println("Invalid choice, defaulting to FULL.");
                yield Charset.FULL;
            }
        };
    }

    private static RateLimitConfig readRateLimitConfig() {
        printRateLimitMenu();
        int choice = readInt("Select rate limit: ");
        return switch (choice) {
            case 1 -> RateLimitConfig.disabled();
            case 2 -> RateLimitConfig.defaultConfig();
            case 3 -> {
                int maxAttempts = readInt("Max attempts: ");
                long windowMs = readLong("Window (ms): ");
                long lockTimeMs = readLong("Lock time (ms): ");
                long baseDelayMs = readLong("Base delay (ms): ");
                yield new RateLimitConfig(true, maxAttempts, windowMs, lockTimeMs, baseDelayMs);
            }
            default -> {
                IO.println("Invalid choice, defaulting to disabled.");
                yield RateLimitConfig.disabled();
            }
        };
    }

    private static void exportStats(StatManager statManager) {
        IO.println("\nExporting stats...");
        StatManager.exportDetailedCsv(statManager);
        StatManager.exportSummaryCsv(statManager);
        IO.println("Stats exported.");
    }

    private static int readInt(String prompt) {
        System.out.print(prompt);
        while (!scanner.hasNextInt()) {
            scanner.next();
            System.out.print(prompt);
        }
        int value = scanner.nextInt();
        scanner.nextLine();
        return value;
    }

    private static String readString(String prompt) {
        System.out.print(prompt);
        return scanner.nextLine().trim();
    }

    private static boolean readBoolean(String prompt) {
        System.out.print(prompt);
        String input = scanner.nextLine().trim().toLowerCase();
        return input.equals("y") || input.equals("yes");
    }

    private static long readLong(String prompt) {
        System.out.print(prompt);
        while (!scanner.hasNextLong()) {
            scanner.next();
            System.out.print(prompt);
        }
        long value = scanner.nextLong();
        scanner.nextLine();
        return value;
    }

    // -------------------------------------------------------------------------
    // Print helpers
    // -------------------------------------------------------------------------

    private static void printModeMenu() {
        IO.println("\n── Mode ───────────────────────");
        IO.println("  1. Single");
        IO.println("  2. Bulk");
        IO.println("  0. Exit");
    }

    private static void printAttackTypeMenu() {
        IO.println("\n── Attack Type ────────────────");
        IO.println("  1. Server");
        IO.println("  2. Hash");
        IO.println("  0. Back");
    }

    private static void printGeneratorMenu() {
        IO.println("\n── Generator ──────────────────");
        IO.println("  1. Brute Force");
        IO.println("  2. Dictionary");
        IO.println("  3. Hybrid");
        IO.println("  4. Profiling");
    }

    private static void printEncodingMenu() {
        IO.println("\n── Encoding ───────────────────");
        IO.println("  1. PLAIN");
        IO.println("  2. SHA256");
        IO.println("  3. SHA256_SALT");
        IO.println("  4. BCRYPT");
    }

    private static void printCharsetMenu() {
        IO.println("\n── Charset ────────────────────");
        IO.println("  1. DECIMAL        (0-9)");
        IO.println("  2. ALPHABETICAL   (a-z, A-Z)");
        IO.println("  3. ALPHABETICAL_LOWER (a-z)");
        IO.println("  4. ALPHABETICAL_UPPER (A-Z)");
        IO.println("  5. SYMBOL         (!@#$%^&*)");
        IO.println("  6. FULL           (0-9, a-z, A-Z, !@#$%^&*)");
    }

    private static void printRateLimitMenu() {
        IO.println("\n── Rate Limit ─────────────────");
        IO.println("  1. Disabled");
        IO.println("  2. Default  (5 attempts / 10s window / 10s lock / 50ms delay)");
        IO.println("  3. Custom");
    }

    private static void printHeader() {
        try {
            File header = new File("src/main/java/com/navi92/passwordCracker/util/header");
            if (header.exists()) {
                Files.readAllLines(header.toPath()).forEach(java.lang.IO::println);
            } else {
                IO.println("No header found!");
            }
        } catch (IOException e) {
            IO.println("Error reading header file");
        }
    }
}