package test;

import org.opentaint.sast.test.util.PositiveRuleSample;
import org.opentaint.sast.test.util.NegativeRuleSample;
import org.apache.lucene.analysis.standard.StandardAnalyzer;
import org.apache.lucene.queryparser.classic.QueryParser;
import org.apache.lucene.queryparser.classic.ParseException;
import org.apache.lucene.queryparser.flexible.core.QueryNodeException;
import org.apache.lucene.queryparser.flexible.standard.StandardQueryParser;
import org.apache.lucene.queryparser.simple.SimpleQueryParser;
import org.apache.lucene.search.Query;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;

public class LuceneInjectionTest {

    @PositiveRuleSample(value = "java/security/halo-lucene-injection.yaml", id = "halo-lucene-injection")
    public Mono<ServerResponse> webfluxQueryParamToClassicParser(ServerRequest request) throws ParseException {
        String q = request.queryParam("q").orElse("");
        QueryParser parser = new QueryParser("body", new StandardAnalyzer());
        Query parsed = parser.parse(q);
        return ServerResponse.ok().bodyValue(parsed.toString());
    }

    @PositiveRuleSample(value = "java/security/halo-lucene-injection.yaml", id = "halo-lucene-injection")
    public Mono<ServerResponse> webfluxPathVarToStandardParser(ServerRequest request) throws QueryNodeException {
        String keyword = request.pathVariable("keyword");
        StandardQueryParser parser = new StandardQueryParser();
        Query parsed = parser.parse(keyword, "body");
        return ServerResponse.ok().bodyValue(parsed.toString());
    }

    @PositiveRuleSample(value = "java/security/halo-lucene-injection.yaml", id = "halo-lucene-injection")
    public Mono<ServerResponse> webfluxHeaderToSimpleParser(ServerRequest request) {
        String q = request.headers().firstHeader("X-Q");
        SimpleQueryParser parser = new SimpleQueryParser(new StandardAnalyzer(), "body");
        Query parsed = parser.parse(q);
        return ServerResponse.ok().bodyValue(parsed.toString());
    }

    @NegativeRuleSample(value = "java/security/halo-lucene-injection.yaml", id = "halo-lucene-injection")
    public Mono<ServerResponse> escapedBeforeClassicParser(ServerRequest request) throws ParseException {
        String q = request.queryParam("q").orElse("");
        String safe = QueryParser.escape(q);
        QueryParser parser = new QueryParser("body", new StandardAnalyzer());
        Query parsed = parser.parse(safe);
        return ServerResponse.ok().bodyValue(parsed.toString());
    }

    @NegativeRuleSample(value = "java/security/halo-lucene-injection.yaml", id = "halo-lucene-injection")
    public Mono<ServerResponse> escapedBeforeStandardParser(ServerRequest request) throws QueryNodeException {
        String keyword = request.pathVariable("keyword");
        String safe = QueryParser.escape(keyword);
        StandardQueryParser parser = new StandardQueryParser();
        Query parsed = parser.parse(safe, "body");
        return ServerResponse.ok().bodyValue(parsed.toString());
    }

    @NegativeRuleSample(value = "java/security/halo-lucene-injection.yaml", id = "halo-lucene-injection")
    public Mono<ServerResponse> hardcodedQueryIsSafe(ServerRequest request) throws ParseException {
        QueryParser parser = new QueryParser("body", new StandardAnalyzer());
        Query parsed = parser.parse("title:hello");
        return ServerResponse.ok().bodyValue(parsed.toString());
    }
}
