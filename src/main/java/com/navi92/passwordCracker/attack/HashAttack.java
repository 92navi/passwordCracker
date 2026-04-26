package com.navi92.passwordCracker.attack;

import com.navi92.passwordCracker.attack.generators.PasswordGenerator;
import com.navi92.passwordCracker.server.security.Credentials;
import com.navi92.passwordCracker.server.security.PasswordEncoder;
import com.navi92.passwordCracker.stat.StatManager;

import java.util.HashMap;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

public class HashAttack {

    private final PasswordGenerator passwordGenerator;
    private final PasswordEncoder passwordEncoder;
    private final StatManager statManager;

    public HashAttack(PasswordGenerator passwordGenerator, PasswordEncoder passwordEncoder) {
        this.passwordGenerator = passwordGenerator;
        this.passwordEncoder = passwordEncoder;
        this.statManager = new StatManager(passwordGenerator.getType());
    }

    public HashMap<String, String> execute(List<Credentials> accounts) {
        statManager.startExperiment();
        HashMap<String, String> crackedPasswords = new HashMap<>();

        accounts.forEach(credentials -> {
            crackedPasswords.put(credentials.getUsername(), crackHash(credentials));
        });

        statManager.endExperiment();
        return crackedPasswords;
    }

    public String crackHash(Credentials credentials) {
        String username = credentials.getUsername();
        IO.println("Cracking user " + username);
        statManager.nextUser(username);
        AtomicReference<String> output = new AtomicReference<>();

        passwordGenerator.generate((password) -> {
            long attempt = statManager.recordAttempt();
            if (attempt % 10_000 == 0) IO.println("Cracking user " + username + " attempt " + attempt);

            if (passwordEncoder.matches(password, credentials)) {
                passwordGenerator.stop();
                output.set(password);
                statManager.success(password);
                IO.println("Successfully cracked hash: \nusername = " + username + "\npassword = " + password + "\nattempt = " + attempt);
            }
        });

        if (!passwordGenerator.isStopped()) {
            passwordGenerator.stop();
            statManager.fail();
            IO.println("Failed to crack user " + username);
        }

        passwordGenerator.reset();
        return output.get();
    }

    public StatManager getStatManager() {
        return statManager;
    }
}