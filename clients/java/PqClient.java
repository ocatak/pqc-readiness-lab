// Minimal HTTPS client with the JDK's default TLS settings (java.net.http.HttpClient).
// Trusts every certificate: it only reports which key-exchange group the JDK negotiates.
// JDK 27+ offers X25519MLKEM768 by default (JEP 527); older JDKs stay classical.
// Usage: java PqClient.java <url>
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public class PqClient {
    public static void main(String[] args) throws Exception {
        TrustManager[] trustAll = { new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            public void checkServerTrusted(X509Certificate[] c, String a) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }};
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, null);
        System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
        HttpClient client = HttpClient.newBuilder().sslContext(ctx).build();
        HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create(args[0])).build(),
                                             HttpResponse.BodyHandlers.ofString());
        System.out.print(r.body());
        System.err.println("java-version=" + System.getProperty("java.version"));
    }
}
