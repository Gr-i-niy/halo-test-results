package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.HttpHeaders;
import reactor.core.publisher.Mono;
import java.net.URI;
import java.util.Map;

public class HaloOpenRedirectTest {

    private static final Map<String, String> ALLOWED = Map.of(
        "home", "/home",
        "login", "/login"
    );

    @PositiveRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public Mono<ServerResponse> queryParamFlowsToTemporaryRedirect(ServerRequest request) {
        String url = request.queryParam("redirect_to").orElse("");
        return ServerResponse.temporaryRedirect(URI.create(url)).build();
    }

    @PositiveRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public Mono<ServerResponse> queryParamFlowsToPermanentRedirect(ServerRequest request) {
        String url = request.queryParam("redirect_to").orElse("");
        return ServerResponse.permanentRedirect(URI.create(url)).build();
    }

    @PositiveRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public Mono<ServerResponse> headerFlowsToSeeOther(ServerRequest request) {
        String url = request.headers().firstHeader("X-Redirect");
        return ServerResponse.seeOther(URI.create(url)).build();
    }

    @PositiveRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public void pathVariableFlowsToLocationHeader(ServerRequest request, ServerHttpResponse response) {
        String url = request.pathVariable("target");
        HttpHeaders headers = response.getHeaders();
        headers.setLocation(URI.create(url));
    }

    @PositiveRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public void queryParamFlowsToLocationAdd(ServerRequest request, ServerHttpResponse response) {
        String url = request.queryParam("u").orElse("");
        response.getHeaders().add("Location", url);
    }

    @NegativeRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public Mono<ServerResponse> allowListedRedirectIsSafe(ServerRequest request) {
        String target = request.queryParam("target").orElse("home");
        String safe = ALLOWED.getOrDefault(target, "/home");
        return ServerResponse.temporaryRedirect(URI.create(safe)).build();
    }

    @NegativeRuleSample(value = "java/security/halo-open-redirect.yaml", id = "halo-open-redirect")
    public Mono<ServerResponse> hardcodedRedirectIsSafe(ServerRequest request) {
        return ServerResponse.temporaryRedirect(URI.create("/home")).build();
    }
}
