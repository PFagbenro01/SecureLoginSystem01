package login;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

// Stores per-user salted PBKDF2 hashes and atomically persists the user database.
public final class UserRepository {
    private static final int ITERATIONS = 210000;
    private static final int KEY_LENGTH_BITS = 256;
    private static final int SALT_LENGTH_BYTES = 16;
    private static final byte[] UNKNOWN_USER_SALT = new byte[SALT_LENGTH_BYTES];

    private final Path storageFile;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, UserRecord> users = new LinkedHashMap<String, UserRecord>();

    public UserRepository(Path storageFile) throws IOException {
        this.storageFile = storageFile.toAbsolutePath().normalize();
        Path parent = this.storageFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        loadUsers();
    }

    public synchronized void register(String username, char[] password)
            throws IOException, GeneralSecurityException {
        String normalizedUsername = normalizeAndValidateUsername(username);
        validatePassword(password);
        if (users.containsKey(normalizedUsername)) {
            throw new IllegalArgumentException("That username is already registered.");
        }

        byte[] salt = new byte[SALT_LENGTH_BYTES];
        secureRandom.nextBytes(salt);
        byte[] hash = deriveHash(password, salt, ITERATIONS);
        UserRecord newRecord = new UserRecord(normalizedUsername, ITERATIONS, salt, hash);

        Map<String, UserRecord> updatedUsers = new LinkedHashMap<String, UserRecord>(users);
        updatedUsers.put(normalizedUsername, newRecord);
        saveUsers(updatedUsers);
        users.put(normalizedUsername, newRecord);
    }

    public synchronized boolean authenticate(String username, char[] password)
            throws GeneralSecurityException {
        String normalizedUsername = normalizeAndValidateUsername(username);
        if (password == null) {
            throw new IllegalArgumentException("Password is required.");
        }

        UserRecord record = users.get(normalizedUsername);
        byte[] salt = record == null ? UNKNOWN_USER_SALT : record.salt;
        int iterations = record == null ? ITERATIONS : record.iterations;
        byte[] expectedHash = record == null ? new byte[KEY_LENGTH_BITS / 8] : record.hash;
        byte[] actualHash = deriveHash(password, salt, iterations);
        return MessageDigest.isEqual(expectedHash, actualHash) && record != null;
    }

    private void loadUsers() throws IOException {
        if (!Files.exists(storageFile)) {
            return;
        }
        List<String> lines = Files.readAllLines(storageFile, StandardCharsets.UTF_8);
        for (int lineNumber = 0; lineNumber < lines.size(); lineNumber++) {
            String[] fields = lines.get(lineNumber).split("\t", -1);
            if (fields.length != 4) {
                throw invalidDatabase(lineNumber);
            }
            try {
                String username = normalizeAndValidateUsername(fields[0]);
                int iterations = Integer.parseInt(fields[1]);
                byte[] salt = Base64.getDecoder().decode(fields[2]);
                byte[] hash = Base64.getDecoder().decode(fields[3]);
                if (iterations < 100000 || iterations > 1000000
                        || salt.length != SALT_LENGTH_BYTES || hash.length != KEY_LENGTH_BITS / 8
                        || users.containsKey(username)) {
                    throw invalidDatabase(lineNumber);
                }
                users.put(username, new UserRecord(username, iterations, salt, hash));
            } catch (IllegalArgumentException ex) {
                throw invalidDatabase(lineNumber);
            }
        }
    }

    private void saveUsers(Map<String, UserRecord> updatedUsers) throws IOException {
        List<String> lines = new ArrayList<String>();
        for (UserRecord record : updatedUsers.values()) {
            lines.add(record.username + "\t" + record.iterations + "\t"
                    + Base64.getEncoder().encodeToString(record.salt) + "\t"
                    + Base64.getEncoder().encodeToString(record.hash));
        }

        Path parent = storageFile.getParent();
        Path tempFile = Files.createTempFile(parent, "users-", ".tmp");
        try {
            Files.write(tempFile, lines, StandardCharsets.UTF_8);
            try {
                Files.move(tempFile, storageFile, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tempFile, storageFile, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tempFile);
        }
    }

    private static String normalizeAndValidateUsername(String username) {
        if (username == null || !username.matches("[A-Za-z0-9._-]{3,32}")) {
            throw new IllegalArgumentException(
                    "Username must be 3-32 characters: letters, digits, dot, underscore, or hyphen.");
        }
        return username.toLowerCase(Locale.ROOT);
    }

    private static void validatePassword(char[] password) {
        if (password == null || password.length < 12) {
            throw new IllegalArgumentException("Password must contain at least 12 characters.");
        }
    }

    private static byte[] deriveHash(char[] password, byte[] salt, int iterations)
            throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, iterations, KEY_LENGTH_BITS);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(keySpec).getEncoded();
        } finally {
            keySpec.clearPassword();
        }
    }

    private static IOException invalidDatabase(int lineNumber) {
        return new IOException("Invalid user database entry on line " + (lineNumber + 1) + ".");
    }

    private static final class UserRecord {
        private final String username;
        private final int iterations;
        private final byte[] salt;
        private final byte[] hash;

        private UserRecord(String username, int iterations, byte[] salt, byte[] hash) {
            this.username = username;
            this.iterations = iterations;
            this.salt = Arrays.copyOf(salt, salt.length);
            this.hash = Arrays.copyOf(hash, hash.length);
        }
    }
}
