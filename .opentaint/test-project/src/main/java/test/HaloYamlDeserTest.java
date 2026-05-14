package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.LoaderOptions;

import java.io.InputStream;

public class HaloYamlDeserTest {

    @PositiveRuleSample(value = "java/security/halo-yaml-deser.yaml", id = "halo-yaml-deserialization")
    public Mono<ServerResponse> pathVarToYamlLoad(ServerRequest request) {
        String yamlText = request.pathVariable("yaml");
        Object obj = new Yaml().load(yamlText);
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-yaml-deser.yaml", id = "halo-yaml-deserialization")
    public Mono<ServerResponse> pathVarToYamlLoadAs(ServerRequest request) {
        String yamlText = request.pathVariable("yaml");
        Yaml y = new Yaml();
        Object obj = y.loadAs(yamlText, Object.class);
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-yaml-deser.yaml", id = "halo-yaml-deserialization")
    public Mono<ServerResponse> queryParamToYamlLoadAll(ServerRequest request) {
        String yamlText = request.queryParam("y").orElse("");
        Yaml y = new Yaml();
        Object obj = y.loadAll(yamlText);
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/halo-yaml-deser.yaml", id = "halo-yaml-deserialization")
    public Mono<ServerResponse> safeConstructorIsSafe(ServerRequest request) {
        String yamlText = request.pathVariable("yaml");
        Yaml y = new Yaml(new SafeConstructor(new LoaderOptions()));
        Object obj = y.load(yamlText);
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/halo-yaml-deser.yaml", id = "halo-yaml-deserialization")
    public Mono<ServerResponse> requestNotUsed(ServerRequest request) {
        String _unused = request.pathVariable("name");
        Yaml y = new Yaml();
        Object o = y.load("hardcoded: yaml");
        return ServerResponse.ok().build();
    }
}
