package com.halo.approximations;

import org.opentaint.ir.approximation.annotation.Approximate;
import org.opentaint.jvm.dataflow.approximations.ArgumentTypeContext;
import org.opentaint.jvm.dataflow.approximations.OpentaintNdUtil;

import java.util.Collections;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Supplier;

import org.reactivestreams.Publisher;
import reactor.core.publisher.SynchronousSink;

/**
 * Dataflow approximation for reactor.core.publisher.Flux lambda-style operators.
 * Models that taint flows from the upstream Flux through lambda parameters
 * into the resulting Flux.
 */
@Approximate(reactor.core.publisher.Flux.class)
public class Flux {

    public reactor.core.publisher.Flux map(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.just(res == null ? new Object() : res);
    }

    public reactor.core.publisher.Flux mapNotNull(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.just(res == null ? new Object() : res);
    }

    public reactor.core.publisher.Flux flatMap(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.from((Publisher) res);
    }

    public reactor.core.publisher.Flux concatMap(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.from((Publisher) res);
    }

    public reactor.core.publisher.Flux flatMapSequential(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.from((Publisher) res);
    }

    public reactor.core.publisher.Flux flatMapIterable(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.fromIterable((Iterable) res);
    }

    public reactor.core.publisher.Flux handle(@ArgumentTypeContext BiConsumer handler) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        final Object[] captured = new Object[1];
        SynchronousSink sink = new SynchronousSink() {
            @Override public reactor.util.context.Context currentContext() { return reactor.util.context.Context.empty(); }
            @Override public void complete() {}
            @Override public void error(Throwable e) {}
            @Override public void next(Object o) { captured[0] = o; }
        };
        handler.accept(upstream, sink);
        return reactor.core.publisher.Flux.just(captured[0] == null ? new Object() : captured[0]);
    }

    public reactor.core.publisher.Flux transform(@ArgumentTypeContext Function transformer) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object res = transformer.apply(self);
        return reactor.core.publisher.Flux.from((Publisher) res);
    }

    public reactor.core.publisher.Flux filterWhen(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.blockFirst();
        fn.apply(upstream);
        return self;
    }

    public reactor.core.publisher.Mono collect(@ArgumentTypeContext Supplier containerSupplier,
                                               @ArgumentTypeContext BiConsumer accumulator) throws Throwable {
        reactor.core.publisher.Flux self = (reactor.core.publisher.Flux) (Object) this;
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object container = containerSupplier.get();
        Object upstream = self.blockFirst();
        accumulator.accept(container, upstream);
        return reactor.core.publisher.Mono.justOrEmpty(container);
    }
}
