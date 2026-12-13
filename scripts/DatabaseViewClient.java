// Disposable JDBC client for database_views_lab.py. No Dynamic Immunity library is loaded by this process.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.util.Properties;
import java.util.UUID;

public final class DatabaseViewClient {
    private static Properties tls(String driver, Path ca) throws Exception {
        var options = new Properties();
        if ("postgresql".equals(driver)) {
            options.setProperty("sslmode", "verify-full");
            options.setProperty("sslrootcert", ca.toString());
            options.setProperty("prepareThreshold", "1");
        } else if ("mysql".equals(driver)) {
            var store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            try (var in = Files.newInputStream(ca)) {
                store.setCertificateEntry("test", CertificateFactory.getInstance("X.509").generateCertificate(in));
            }
            var password = UUID.randomUUID().toString();
            var file = Files.createTempFile(ca.getParent(), "test-ca", ".p12");
            try (var out = Files.newOutputStream(file)) {
                store.store(out, password.toCharArray());
            }
            options.setProperty("sslMode", "VERIFY_IDENTITY");
            options.setProperty("trustCertificateKeyStoreType", "PKCS12");
            options.setProperty("trustCertificateKeyStoreUrl", file.toUri().toString());
            options.setProperty("trustCertificateKeyStorePassword", password);
            options.setProperty("fallbackToSystemTrustStore", "false");
            options.setProperty("useServerPrepStmts", "true");
            options.setProperty("allowLoadLocalInfile", "false");
        } else {
            throw new IllegalArgumentException();
        }
        return options;
    }

    private static Connection login(String url, Properties tls, String name, String secret) throws Exception {
        var options = new Properties();
        options.putAll(tls);
        options.setProperty("user", name);
        options.setProperty("password", secret);
        return DriverManager.getConnection(url, options);
    }

    private static void verify(boolean ok) {
        if (!ok) throw new IllegalStateException("unexpected JDBC result");
    }

    private static int amount(PreparedStatement query) throws Exception {
        query.setInt(1, 1);
        try (var rows = query.executeQuery()) {
            if (!rows.next()) return -1;
            int value = rows.getInt(1);
            verify(!rows.next());
            return value;
        }
    }

    private static int update(PreparedStatement statement, int amount) throws Exception {
        statement.setInt(1, amount);
        statement.setInt(2, 1);
        return statement.executeUpdate();
    }

    private static void run(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        var options = tls(args[0], Path.of(args[2]));
        var url = "jdbc:" + args[0] + "://127.0.0.1:" + Integer.parseInt(args[1]) + "/tenant_a";
        DriverManager.setLoginTimeout(5);
        try (var east = login(url, options, "di_east", input.readLine());
             var west = login(url, options, "di_west", input.readLine());
             var read = east.prepareStatement("SELECT amount FROM di_east WHERE id=?");
             var other = west.prepareStatement("SELECT amount FROM di_west WHERE id=?");
             var write = east.prepareStatement("UPDATE di_east_edit SET amount=? WHERE id=?");
             var separate = west.prepareStatement("UPDATE di_west_edit SET amount=? WHERE id=?")) {
            verify(amount(read) == -1 && amount(other) == -1);
            System.out.println("ready");
            verify("open".equals(input.readLine()));
            verify(amount(read) == 43 && update(write, 45) == 1 && amount(other) == 45);
            verify(update(write, 43) == 1);
            System.out.println("open");
            verify("restricted".equals(input.readLine()));
            verify(amount(read) == -1 && update(write, 97) == 0 && amount(other) == 43);
            verify(update(separate, 47) == 1 && amount(other) == 47 && update(separate, 43) == 1);
            System.out.println("restricted");
            verify("expired".equals(input.readLine()));
            verify(amount(other) == -1 && update(separate, 81) == 0);
            System.out.println("expired");
        }
    }

    public static void main(String[] args) {
        try {
            run(args);
        } catch (Exception failure) {
            System.err.println("JDBC trial failed: " + failure.getClass().getSimpleName());
            System.exit(1);
        }
    }
}
