package com.navi92.passwordCracker.stat;

import com.navi92.passwordCracker.attack.generators.AttackType;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

public class StatManager {

    public final List<UserStat> results = new ArrayList<>();
    private final AttackType attackType;
    private final AtomicLong attempts;
    private long experimentStart;
    private long experimentEnd;
    private String currentUser;
    private long userStartTime;

    public StatManager(AttackType attackType) {
        this.attackType = attackType;
        attempts = new AtomicLong(0);
    }

    public void startExperiment() {
        experimentStart = System.currentTimeMillis();
    }

    public void endExperiment() {
        experimentEnd = System.currentTimeMillis();
    }

    public void nextUser(String username) {
        if (currentUser != null) {
            fail();
        }

        currentUser = username;
        userStartTime = System.currentTimeMillis();
        attempts.set(0);
    }

    public long recordAttempt() {
        return attempts.addAndGet(1);
    }

    public void success(String password) {
        long time = System.currentTimeMillis() - userStartTime;

        results.add(new UserStat(
                currentUser,
                password,
                attempts.get(),
                time,
                true
        ));

        currentUser = null;
    }

    public void fail() {
        long time = System.currentTimeMillis() - userStartTime;

        results.add(new UserStat(
                currentUser,
                null,
                attempts.get(),
                time,
                false
        ));

        currentUser = null;
    }

    public List<UserStat> getResults() {
        return results;
    }

    public AttackType getAttackType() {
        return attackType;
    }

    public long getTotalTime() {
        return experimentEnd - experimentStart;
    }

    public long getTotalAttempts() {
        return results.stream().mapToLong(UserStat::attempts).sum();
    }

    public double getAverageTime() {
        return results.stream().mapToLong(UserStat::timeMillis).average().orElse(0);
    }

    public double getAverageAttempts() {
        return results.stream().mapToLong(UserStat::attempts).average().orElse(0);
    }

    public long getSuccessCount() {
        return results.stream().filter(UserStat::success).count();
    }

    public double getSuccessRate() {
        if (results.isEmpty()) return 0;
        return (double) getSuccessCount() / results.size();
    }


    public static File exportDetailedCsv(StatManager statManager) {
        String fileName = "attack_" + statManager.getAttackType() + "_" + System.currentTimeMillis() + ".csv";
        File file = new File(fileName);

        try (FileWriter writer = new FileWriter(file)) {

            writer.write("username,success,password,type,attempts,time_ms\n");

            for (UserStat stat : statManager.getResults()) {
                writer.write(escape(stat.username()) + ",");
                writer.write(stat.success() + ",");
                writer.write(escape(stat.password()) + ",");
                writer.write(getPasswordType(stat.username()) + ",");
                writer.write(stat.attempts() + ",");
                writer.write(stat.timeMillis() + "\n");
            }

        } catch (IOException e) {
            e.printStackTrace();
        }

        return file;
    }

    private static String getPasswordType(String username) {
        char lastChar = username.charAt(username.length() - 1);

        return switch (lastChar) {
            case 'p' -> "popular";
            case 's' -> "simple";
            case 'r' -> "random";
            default -> "unknown";
        };
    }

    public static File exportSummaryCsv(StatManager statManager) {
        String fileName = "summary_" + statManager.getAttackType() + "_" + System.currentTimeMillis() + ".csv";
        File file = new File(fileName);

        try (FileWriter writer = new FileWriter(file)) {

            writer.write("attack_type,total_users,success_count,success_rate,avg_attempts,avg_time_ms,total_attempts,total_time_ms\n");

            writer.write(escape(statManager.getAttackType().toString()) + ",");
            writer.write(statManager.getResults().size() + ",");
            writer.write(statManager.getSuccessCount() + ",");
            writer.write(statManager.getSuccessRate() + ",");
            writer.write(statManager.getAverageAttempts() + ",");
            writer.write(statManager.getAverageTime() + ",");
            writer.write(statManager.getTotalAttempts() + ",");
            writer.write(statManager.getTotalTime() + "\n");

        } catch (IOException e) {
            e.printStackTrace();
        }

        return file;
    }

    private static String escape(String value) {
        if (value == null) return "";

        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            value = value.replace("\"", "\"\"");
            return "\"" + value + "\"";
        }

        return value;
    }
}