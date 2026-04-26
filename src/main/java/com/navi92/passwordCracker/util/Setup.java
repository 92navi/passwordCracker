package com.navi92.passwordCracker.util;

import com.navi92.passwordCracker.attack.util.DictionaryLoader;
import com.navi92.passwordCracker.server.postgres.DB;
import com.navi92.passwordCracker.server.security.Credentials;
import com.navi92.passwordCracker.server.security.EncodingType;
import com.navi92.passwordCracker.server.security.PasswordEncoder;
import com.navi92.passwordCracker.server.security.PasswordEncoderFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class Setup {

    public static AtomicLong counter = new AtomicLong();

    static void main() {
        java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Europe/Kyiv"));
        try (var conn = DB.connect()) {

            PasswordEncoder passwordEncoder = PasswordEncoderFactory.getEncoder(EncodingType.PLAIN);
            DictionaryLoader loader = new DictionaryLoader(Path.of("import/passwords-dataset-complex"));
            AtomicInteger count = new AtomicInteger();

            loader.stream((password) -> {

                Credentials cred = passwordEncoder.encode(password.substring(0, 3));
                cred.setUsername(count.getAndIncrement() + "r");
                try {
                    insertUser(conn, "usersplain_3", cred);
                } catch (SQLException e) {
                    throw new RuntimeException(e);
                }
            }, false);

//            truncateTable(conn, "usersplain");
        } catch (SQLException | IOException e) {
            e.printStackTrace();
        }

//        // Attack tests
//        AttackExecutor exec = new AttackExecutor();

//        // Profiling Attack
//        PasswordGenerator pg = new ProfilingGenerator(List.of("Ivan"), Charset.DECIMAL, 4, exec);
//        pg.generate(IO::println);

//        // Brute-force Attack
//        var bg = new BruteForceGenerator(Charset.ALPHABETICAL_LOWER, 2, exec);
//        bg.generate(IO::println);

        // Dictionary Attack
//        var dg = new DictionaryGenerator(new DictionaryLoader(Path.of("rockyou-300_000.txt")), exec);
//        System.out.println("fe");
//        AtomicReference<Integer> attempt = new AtomicReference<>(0);
//        dg.generate(p -> {
//             IO.println("Cracking user " + "0" + " attempt " + attempt.accumulateAndGet(1, Integer::sum));
//
//            if (Objects.equals(p, "hello123")) {
//                dg.stop();
//                IO.println("Successfully cracked hash: \nusername = " + "0" + "\npassword = " + p + "\nattempt = " + attempt);
//            }
//        });

//        // Hybrid Attack
//        var dg = new HybridGenerator(new DictionaryLoader(Path.of("wordlist.txt")), Charset.DECIMAL, 3, exec);
//        dg.generate(p -> {
//            long n = counter.incrementAndGet();
//            if (n % 10_000 == 0) {
//                System.out.println("Processed: " + n);
//            }
//        });

//        IO.println("Attack completed");
//        exec.shutdown();

//        ServerAttack server_attack = new ServerAttack(new BruteForceGenerator(Charset.FULL, 3));
//        try (ServerAPI api = new ServerAPI("usersplain", EncodingType.PLAIN, RateLimitConfig.disabled());){
//            IO.println(server_attack.execute(api).toString());
//            StatManager statManager = server_attack.getStatManager();
//            StatManager.exportDetailedCsv(statManager);
//            StatManager.exportSummaryCsv(statManager);
//        } catch (SQLException e) {
//            throw new RuntimeException(e);
//        }
//
//        HashAttack hash_attack = new HashAttack(new DictionaryGenerator(new DictionaryLoader(Path.of("rockyou-300_000.txt")), new AttackExecutor()), PasswordEncoderFactory.getEncoder(EncodingType.PLAIN));
//        try (
//            ServerAPI api = new ServerAPI("usersplain", EncodingType.PLAIN, RateLimitConfig.disabled());) {
//            IO.println(hash_attack.execute(api.getDatabaseLeak()).toString());
//            StatManager statManager = hash_attack.getStatManager();
//            StatManager.exportDetailedCsv(statManager);
//            StatManager.exportSummaryCsv(statManager);
//        } catch (SQLException e) {
//            throw new RuntimeException(e);
//        }
    }

    private static void insertUser(Connection conn, String table, Credentials creds) throws SQLException {
        var sql = "INSERT INTO " + table + " (username, password, salt) VALUES (?, ?, ?)";

        try (var pstmt = conn.prepareStatement(sql)) {

            pstmt.setString(1, creds.getUsername());
            pstmt.setString(2, creds.getPassword());
            pstmt.setString(3, creds.getSalt());

            pstmt.executeUpdate();
        }
    }

    private static void truncateTable(Connection conn, String table) throws SQLException {
        var sql = "TRUNCATE TABLE " + table;

        try (var stmt = conn.createStatement()) {
            stmt.executeUpdate(sql);
        }
    }
}
