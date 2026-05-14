package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;
import java.io.IOException;
import java.util.Map;
import java.util.Optional;

public class WebFluxSourceTest {

    @PositiveRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> pathVariableFlowsToExec(ServerRequest request) throws IOException {
        String name = request.pathVariable("name");
        Runtime.getRuntime().exec(name);
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> queryParamFlowsToExec(ServerRequest request) throws IOException {
        Optional<String> q = request.queryParam("q");
        Runtime.getRuntime().exec(q.orElse(""));
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> headerFlowsToExec(ServerRequest request) throws IOException {
        ServerRequest.Headers headers = request.headers();
        String ua = headers.firstHeader("User-Agent");
        Runtime.getRuntime().exec(ua);
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> pathVariablesMapFlowsToExec(ServerRequest request) throws IOException {
        Map<String, String> vars = request.pathVariables();
        Runtime.getRuntime().exec(vars.get("cmd"));
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> queryParamsFlowsToExec(ServerRequest request) throws IOException {
        Runtime.getRuntime().exec(request.queryParams().getFirst("q"));
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> cookiesFlowsToExec(ServerRequest request) throws IOException {
        Runtime.getRuntime().exec(request.cookies().getFirst("session").getValue());
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> hardcodedCommandIsSafe(ServerRequest request) throws IOException {
        Runtime.getRuntime().exec("ls -la /tmp");
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/webflux-command-injection-test.yaml", id = "webflux-command-injection-test")
    public Mono<ServerResponse> requestNotUsedForExec(ServerRequest request) throws IOException {
        String _unused = request.pathVariable("name");
        Runtime.getRuntime().exec("echo hello");
        return ServerResponse.ok().build();
    }
}
