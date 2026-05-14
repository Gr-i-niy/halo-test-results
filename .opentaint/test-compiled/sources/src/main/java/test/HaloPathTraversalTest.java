package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

import org.apache.commons.io.FilenameUtils;

public class HaloPathTraversalTest {

    private final Path rootDir = Paths.get("/var/halo/backups");

    @PositiveRuleSample(value = "java/security/halo-path-traversal.yaml", id = "halo-path-traversal")
    public Mono<ServerResponse> pathVariableFlowsToNewInputStream(ServerRequest request) throws IOException {
        String filename = request.pathVariable("filename");
        InputStream in = Files.newInputStream(rootDir.resolve(filename));
        in.close();
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-path-traversal.yaml", id = "halo-path-traversal")
    public Mono<ServerResponse> pathVariableFlowsToFilesCopy(ServerRequest request) throws IOException {
        String filename = request.pathVariable("filename");
        Path target = rootDir.resolve(filename);
        Files.copy(Paths.get("/tmp/src"), target, StandardCopyOption.REPLACE_EXISTING);
        return ServerResponse.ok().build();
    }

    @PositiveRuleSample(value = "java/security/halo-path-traversal.yaml", id = "halo-path-traversal")
    public Mono<ServerResponse> queryParamFlowsToReadAllBytes(ServerRequest request) throws IOException {
        String name = request.queryParam("name").orElse("");
        Files.readAllBytes(rootDir.resolve(name));
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/halo-path-traversal.yaml", id = "halo-path-traversal")
    public Mono<ServerResponse> sanitizedWithFilenameUtilsGetName(ServerRequest request) throws IOException {
        String filename = request.pathVariable("filename");
        String safe = FilenameUtils.getName(filename);
        InputStream in = Files.newInputStream(rootDir.resolve(safe));
        in.close();
        return ServerResponse.ok().build();
    }

    @NegativeRuleSample(value = "java/security/halo-path-traversal.yaml", id = "halo-path-traversal")
    public Mono<ServerResponse> hardcodedPathIsSafe(ServerRequest request) throws IOException {
        String _unused = request.pathVariable("filename");
        InputStream in = Files.newInputStream(Paths.get("/var/halo/backups/static.txt"));
        in.close();
        return ServerResponse.ok().build();
    }
}
