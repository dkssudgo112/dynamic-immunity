package immunity.guacamole;

import java.io.InputStream;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;
import java.util.Properties;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.apache.guacamole.GuacamoleException;
import org.apache.guacamole.GuacamoleSecurityException;
import org.apache.guacamole.net.GuacamoleTunnel;
import org.apache.guacamole.net.auth.*;
import org.apache.guacamole.net.auth.credentials.UserCredentials;
import org.apache.guacamole.protocol.GuacamoleClientInformation;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Dedicated Guacamole broker. Never authenticate a user or grant access to a connection. */
public final class Admission extends AbstractAuthenticationProvider {
    private final SecureRandom random = new SecureRandom();
    private final Properties settings = new Properties();

    @Override public String getIdentifier() { return "dynamic-immunity"; }

    public Admission() {
        try (InputStream in = Admission.class.getResourceAsStream("/di-admission.properties")) {
            settings.load(in);
        }
        catch (Exception ex) {
            // Keep the decorator active even when configuration is missing.
            settings.clear();
        }
    }

    private static GuacamoleSecurityException deny() {
        return new GuacamoleSecurityException("Desktop admission refused.");
    }

    private static String hex(byte[] bytes) {
        StringBuilder value = new StringBuilder();
        for (byte b : bytes) {
            value.append(Character.forDigit((b & 255) >>> 4, 16));
            value.append(Character.forDigit(b & 15, 16));
        }
        return value.toString();
    }

    private static String hash(byte[] bytes) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static X509Certificate cert(Path path) throws Exception {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > 65536) throw deny();
        try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    private static byte[] decodePem(String text, String label) throws Exception {
        String start = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        if (!text.startsWith(start) || !text.endsWith(end)) throw deny();
        String body = text.substring(start.length(), text.length() - end.length());
        return Base64.getDecoder().decode(body.replaceAll("\\s", ""));
    }

    // Per admission, reread the dedicated files. Do not alter the container's default trust store.
    private HttpClient client() throws Exception {
        Path root = Path.of(settings.getProperty("tls_dir"));
        Path file = root.resolve("client.key");
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 32768) throw deny();
        for (PosixFilePermission perm : Files.getPosixFilePermissions(file, LinkOption.NOFOLLOW_LINKS))
            if (perm != PosixFilePermission.OWNER_READ && perm != PosixFilePermission.OWNER_WRITE) throw deny();
        X509Certificate leaf = cert(root.resolve("client.pem"));
        if (!hash(leaf.getEncoded()).equals(settings.getProperty("cert_sha256"))) throw deny();
        leaf.checkValidity();
        String pem = Files.readString(file, US_ASCII).trim();
        byte[] key = decodePem(pem, "PRIVATE KEY");
        KeyStore identity = KeyStore.getInstance("PKCS12");
        identity.load(null, null);
        identity.setKeyEntry("broker", KeyFactory.getInstance(leaf.getPublicKey().getAlgorithm())
                .generatePrivate(new PKCS8EncodedKeySpec(key)), new char[0], new X509Certificate[]{leaf});
        KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(identity, new char[0]);
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("site", cert(root.resolve("site-ca.pem")));
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(trust);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(km.getKeyManagers(), tm.getTrustManagers(), null);
        return HttpClient.newBuilder().sslContext(tls).version(HttpClient.Version.HTTP_1_1)
                .proxy(ProxySelector.of(null)).followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(2)).build();
    }

    private final class Check {
        final String member;
        final String actor;
        final String nonce;
        final HttpClient http;

        Check(Connection entry, String user) throws Exception {
            String parent = entry.getParentIdentifier();
            String record = entry.getIdentifier() + "\n" + ("ROOT".equals(parent) ? "0" : parent)
                    + "\n" + entry.getConfiguration().getProtocol() + "\n" + entry.getName();
            member = hash(record.getBytes(UTF_8));
            actor = Base64.getUrlEncoder().withoutPadding().encodeToString(user.getBytes(UTF_8));
            byte[] id = new byte[32];
            random.nextBytes(id);
            nonce = hex(id);
            http = client();
        }

        void send(String phase, String expected) throws Exception {
            // All fields are restricted ASCII. The order is the canonical JSON order at the site.
            String payload = "{\"actor\":\"" + actor + "\",\"binding\":\"" + settings.getProperty("binding")
                    + "\",\"channel\":\"" + settings.getProperty("channel") + "\",\"member\":\"" + member
                    + "\",\"node\":\"" + settings.getProperty("node") + "\",\"nonce\":\"" + nonce
                    + "\",\"phase\":\"" + phase + "\",\"tenant\":\"" + settings.getProperty("tenant") + "\"}";
            HttpRequest req = HttpRequest.newBuilder(URI.create(settings.getProperty("endpoint") + "/v1/desktop"))
                    .header("Content-Type","application/json").timeout(Duration.ofSeconds(3))
                    .POST(HttpRequest.BodyPublishers.ofString(payload, US_ASCII)).build();
            HttpResponse<String> answer = http.send(req, info -> {
                long n = info.headers().firstValueAsLong("Content-Length").orElse(-1);
                if (info.statusCode() != 200 || n <= 0 || n > 1024
                        || !info.headers().firstValue("Content-Type").orElse("").equals("application/json")
                        || info.headers().firstValue("Transfer-Encoding").isPresent())
                    throw new IllegalArgumentException();
                return HttpResponse.BodySubscribers.ofString(US_ASCII);
            });
            String prefix = "{\"decision\":\"" + expected + "\",\"request\":\"" + hash(payload.getBytes(US_ASCII))
                    + "\",\"revision\":";
            if (!answer.body().startsWith(prefix) || !answer.body().substring(prefix.length()).matches("[1-9][0-9]*}"))
                throw deny();
        }
    }

    private final class Desktop extends DelegatingConnection {
        private final String user;
        Desktop(Connection delegate, String user) { super(delegate); this.user = user; }
        Connection original() { return getDelegateConnection(); }

        @Override public GuacamoleTunnel connect(GuacamoleClientInformation info) throws GuacamoleException {
            return connect(info, Collections.emptyMap());
        }
        @Override public GuacamoleTunnel connect(GuacamoleClientInformation info, Map<String,String> tokens)
                throws GuacamoleException {
            Check ticket;
            try {
                if (user == null || user.isEmpty()) throw deny();
                ticket = new Check(original(), user);
                ticket.send("check", "pass");
            }
            catch (Exception ex) { throw deny(); }
            GuacamoleTunnel tunnel = original().connect(info, tokens);
            if (tunnel == null) throw deny();
            try {
                ticket.send("opened", "recorded");
                return tunnel;
            }
            catch (Exception ex) {
                tunnel.close();
                throw deny();
            }
        }
    }

    // The final member of a balancing group is unknown at this API boundary.
    private static final class Group extends DelegatingConnectionGroup {
        Group(ConnectionGroup inner) { super(inner); }
        ConnectionGroup original() { return getDelegateConnectionGroup(); }
        @Override public GuacamoleTunnel connect(GuacamoleClientInformation info) throws GuacamoleException {
            throw deny();
        }
        @Override public GuacamoleTunnel connect(GuacamoleClientInformation info, Map<String,String> tokens)
                throws GuacamoleException { throw deny(); }
    }

    private static final class Existing extends AbstractActiveConnection {
        final ActiveConnection original;
        Existing(ActiveConnection active) {
            original = active;
            setIdentifier(active.getIdentifier());
            setConnectionIdentifier(active.getConnectionIdentifier());
            setSharingProfileIdentifier(active.getSharingProfileIdentifier());
            setUsername(active.getUsername());
            setRemoteHost(active.getRemoteHost());
            setStartDate(active.getStartDate());
        }
        @Override public UserCredentials getSharingCredentials(String id) throws GuacamoleException { throw deny(); }
        @Override public GuacamoleTunnel connect(GuacamoleClientInformation info, Map<String,String> tokens)
                throws GuacamoleException { throw deny(); }
    }

    @Override public UserContext decorate(UserContext context, AuthenticatedUser login, Credentials unused) {
        String provider = context.getAuthenticationProvider().getIdentifier();
        // Only an identity resolved by the selected JDBC directory can open a direct connection.
        String actor = provider.equals(settings.getProperty("driver")) ? context.self().getIdentifier() : null;
        return new DelegatingUserContext(context) {
            @Override public Directory<Connection> getConnectionDirectory() throws GuacamoleException {
                return new DecoratingDirectory<Connection>(super.getConnectionDirectory()) {
                    protected Connection decorate(Connection entry) { return new Desktop(entry, actor); }
                    protected Connection undecorate(Connection entry) {
                        return entry instanceof Desktop ? ((Desktop)entry).original() : entry;
                    }
                };
            }
            @Override public Directory<ConnectionGroup> getConnectionGroupDirectory() throws GuacamoleException {
                return new DecoratingDirectory<ConnectionGroup>(super.getConnectionGroupDirectory()) {
                    protected ConnectionGroup decorate(ConnectionGroup group) { return new Group(group); }
                    protected ConnectionGroup undecorate(ConnectionGroup group) {
                        return group instanceof Group ? ((Group)group).original() : group;
                    }
                };
            }
            @Override public ConnectionGroup getRootConnectionGroup() throws GuacamoleException {
                return new Group(super.getRootConnectionGroup());
            }
            @Override public Directory<ActiveConnection> getActiveConnectionDirectory() throws GuacamoleException {
                return new DecoratingDirectory<ActiveConnection>(super.getActiveConnectionDirectory()) {
                    protected ActiveConnection decorate(ActiveConnection entry) { return new Existing(entry); }
                    protected ActiveConnection undecorate(ActiveConnection entry) {
                        return entry instanceof Existing ? ((Existing)entry).original : entry;
                    }
                };
            }
        };
    }

    @Override public UserContext redecorate(UserContext previous, UserContext context,
            AuthenticatedUser login, Credentials credentials) {
        return decorate(context, login, credentials);
    }
}
