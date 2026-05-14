package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.client.RestTemplate;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.util.Set;

public class HaloSsrfTest {

    private final WebClient webClient = WebClient.builder().build();
    private final RestTemplate restTemplate = new RestTemplate();

    // ---------- Positives ----------

    @PositiveRuleSample(value = "java/security/halo-ssrf.yaml", id = "halo-ssrf")
    public Mono<ServerResponse> webfluxPathVarToWebClient(ServerRequest request) {
        // Simulates UploadFromUrlRequest.url -> WebClient.get().uri(...)
        String url = request.pathVariable("url");
        webClient.get().uri(url).retrieve().bodyToMono(String.class).subscribe();
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-ssrf.yaml", id = "halo-ssrf")
    public Mono<ServerResponse> webfluxPathVariableToUrlOpenConnection(ServerRequest request)
        throws IOException {
        String target = request.pathVariable("url");
        URL url = new URL(target);
        URLConnection conn = url.openConnection();
        conn.connect();
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-ssrf.yaml", id = "halo-ssrf")
    public Mono<ServerResponse> webfluxQueryParamToRestTemplate(ServerRequest request) {
        String target = request.queryParam("u").orElse("");
        restTemplate.getForObject(target, String.class);
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-ssrf.yaml", id = "halo-ssrf")
    public Mono<ServerResponse> webfluxQueryParamToUriCreate(ServerRequest request) throws IOException {
        String target = request.queryParam("u").orElse("");
        URI uri = URI.create(target);
        URL url = uri.toURL();
        url.openStream();
        return ServerResponse.ok().build();
    }

    // ---------- Negatives ----------

    @NegativeRuleSample(value = "java/security/halo-ssrf.yaml", id = "halo-ssrf")
    public Mono<ServerResponse> hardcodedUriIsSafe(ServerRequest request) {
        webClient.get().uri("https://api.example.com/data").retrieve().bodyToMono(String.class).subscribe();
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/halo-ssrf.yaml", id = "halo-ssrf")
    public Mono<ServerResponse> allowListedHostIsSafe(ServerRequest request) {
        // Untrusted input is read but never reaches the outbound call;
        // we look up a fixed URL by key from a hardcoded allowlist.
        String key = request.queryParam("k").orElse("default");
        String fixed;
        if ("a".equals(key)) {
            fixed = "https://a.example.com";
        } else {
            fixed = "https://b.example.com";
        }
        restTemplate.getForObject(fixed, String.class);
        return ServerResponse.ok().build();
    }
}
