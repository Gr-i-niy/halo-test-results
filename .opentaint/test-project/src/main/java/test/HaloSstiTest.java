package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.thymeleaf.ITemplateEngine;
import org.thymeleaf.context.IContext;
import reactor.core.publisher.Mono;
import java.util.Map;

public class HaloSstiTest {

    private ITemplateEngine engine;

    @PositiveRuleSample(value = "java/security/halo-ssti.yaml", id = "halo-ssti")
    public Mono<ServerResponse> queryParamFlowsToRender(ServerRequest request) {
        String tpl = request.queryParam("tpl").orElse("index");
        return ServerResponse.ok().render(tpl, Map.of());
    }

    @PositiveRuleSample(value = "java/security/halo-ssti.yaml", id = "halo-ssti")
    public Mono<ServerResponse> pathVariableFlowsToRender(ServerRequest request) {
        String tpl = request.pathVariable("name");
        return ServerResponse.ok().render(tpl);
    }

    @PositiveRuleSample(value = "java/security/halo-ssti.yaml", id = "halo-ssti")
    public void pathVariableFlowsToEngineProcess(ServerRequest request, IContext ctx) {
        String tpl = request.pathVariable("name");
        engine.process(tpl, ctx);
    }

    @NegativeRuleSample(value = "java/security/halo-ssti.yaml", id = "halo-ssti")
    public Mono<ServerResponse> constantTemplateNameWithTaintedModelIsSafe(ServerRequest request) {
        String tainted = request.queryParam("name").orElse("");
        // Template name is a constant; tainted value only used inside the model.
        return ServerResponse.ok().render("index", Map.of("name", tainted));
    }

    @NegativeRuleSample(value = "java/security/halo-ssti.yaml", id = "halo-ssti")
    public void constantTemplateNameToEngineProcess(ServerRequest request, IContext ctx) {
        String _unused = request.pathVariable("name");
        engine.process("index", ctx);
    }
}
