import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Celestial Eye - Java HTTP Security Header Analyzer Module.
 *
 * Fetches HTTP response headers for an authorized target URL and outputs
 * structured JSON diagnostics for security headers, CORS, and information
 * disclosure headers.
 */
public class HeaderAnalyzer {

    private static final String[] SECURITY_HEADERS = {
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",
        "referrer-policy",
        "permissions-policy"
    };

    private static final String[] DISCLOSURE_HEADERS = {
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-generator"
    };

    public static void main(String[] args) {
        if (args.length < 1 || args[0].isBlank()) {
            System.out.println("{\"error\":\"Target URL argument is required.\"}");
            System.exit(1);
        }

        String targetUrl = args[0].trim();
        try {
            HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(10))
                .build();

            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(targetUrl))
                .timeout(Duration.ofSeconds(12))
                .header("User-Agent", "CelestialEye-HeaderAnalyzer/1.0")
                .GET()
                .build();

            HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
            HttpHeaders headers = response.headers();
            Map<String, List<String>> rawMap = headers.map();

            Map<String, String> normalized = new LinkedHashMap<>();
            for (Map.Entry<String, List<String>> entry : rawMap.entrySet()) {
                normalized.put(entry.getKey().toLowerCase(), String.join(", ", entry.getValue()));
            }

            List<String> presentSecurity = new ArrayList<>();
            List<String> missingSecurity = new ArrayList<>();
            for (String h : SECURITY_HEADERS) {
                if (normalized.containsKey(h)) {
                    presentSecurity.add(h);
                } else {
                    missingSecurity.add(h);
                }
            }

            Map<String, String> disclosures = new LinkedHashMap<>();
            for (String h : DISCLOSURE_HEADERS) {
                if (normalized.containsKey(h)) {
                    disclosures.put(h, normalized.get(h));
                }
            }

            StringBuilder json = new StringBuilder();
            json.append("{");
            json.append("\"engine\":\"java-header-analyzer\",");
            json.append("\"status_code\":").append(response.statusCode()).append(",");
            json.append("\"final_url\":\"").append(escapeJson(response.uri().toString())).append("\",");
            json.append("\"headers\":").append(mapToJson(normalized)).append(",");
            json.append("\"present_security_headers\":").append(listToJson(presentSecurity)).append(",");
            json.append("\"missing_security_headers\":").append(listToJson(missingSecurity)).append(",");
            json.append("\"disclosure_headers\":").append(mapToJson(disclosures)).append(",");
            json.append("\"set_cookies\":").append(listToJson(rawMap.getOrDefault("set-cookie", List.of())));
            json.append("}");

            System.out.println(json);
        } catch (IOException | InterruptedException | IllegalArgumentException ex) {
            System.out.println("{\"error\":\"" + escapeJson(ex.getMessage()) + "\"}");
            System.exit(2);
        }
    }

    private static String mapToJson(Map<String, String> map) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, String> e : map.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(escapeJson(e.getKey())).append("\":\"")
              .append(escapeJson(e.getValue())).append("\"");
        }
        sb.append("}");
        return sb.toString();
    }

    private static String listToJson(List<String> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(escapeJson(list.get(i))).append("\"");
        }
        sb.append("]");
        return sb.toString();
    }

    private static String escapeJson(String value) {
        if (value == null) return "";
        return value
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\r", "\\r")
            .replace("\n", "\\n")
            .replace("\t", "\\t");
    }
}
