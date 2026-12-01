package login;

import java.io.Console;
import java.io.IOException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Scanner;

// Interactive registration and authentication backed by the local hashed-user store.
public final class LoginApp {
    private LoginApp() {
    }

    public static void main(String[] args) {
        try {
            UserRepository repository = new UserRepository(Paths.get("user-data", "users.db"));
            Console console = System.console();
            Scanner scanner = console == null ? new Scanner(System.in) : null;
            boolean running = true;

            System.out.println("Secure Login System");
            while (running) {
                System.out.println();
                System.out.println("1. Register");
                System.out.println("2. Log in");
                System.out.println("0. Exit");
                String choice = readLine(console, scanner, "Select: ");
                switch (choice.trim()) {
                    case "1":
                        handleRegistration(console, scanner, repository);
                        break;
                    case "2":
                        handleLogin(console, scanner, repository);
                        break;
                    case "0":
                        running = false;
                        break;
                    default:
                        System.out.println("Choose one of the listed options.");
                }
            }
            System.out.println("Goodbye.");
        } catch (IOException | GeneralSecurityException ex) {
            System.err.println("Unable to use the user store: " + ex.getMessage());
        }
    }

    private static void handleRegistration(Console console, Scanner scanner, UserRepository repository)
            throws IOException, GeneralSecurityException {
        String username = readLine(console, scanner, "Username: ");
        char[] password = readPassword(console, scanner, "Password (12+ characters): ");
        try {
            repository.register(username, password);
            System.out.println("Registration successful.");
        } catch (IllegalArgumentException ex) {
            System.out.println("Registration failed: " + ex.getMessage());
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static void handleLogin(Console console, Scanner scanner, UserRepository repository)
            throws GeneralSecurityException {
        String username = readLine(console, scanner, "Username: ");
        char[] password = readPassword(console, scanner, "Password: ");
        try {
            if (repository.authenticate(username, password)) {
                System.out.println("Login successful.");
            } else {
                System.out.println("Invalid username or password.");
            }
        } catch (IllegalArgumentException ex) {
            System.out.println("Login failed: " + ex.getMessage());
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static String readLine(Console console, Scanner scanner, String prompt) {
        if (console != null) {
            String value = console.readLine("%s", prompt);
            return value == null ? "" : value;
        }
        System.out.print(prompt);
        return scanner.hasNextLine() ? scanner.nextLine() : "0";
    }

    private static char[] readPassword(Console console, Scanner scanner, String prompt) {
        if (console != null) {
            char[] password = console.readPassword("%s", prompt);
            return password == null ? new char[0] : password;
        }
        System.out.print(prompt);
        return scanner.hasNextLine() ? scanner.nextLine().toCharArray() : new char[0];
    }
}
