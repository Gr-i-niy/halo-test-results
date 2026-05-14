package com.halo.approximations;

import org.opentaint.ir.approximation.annotation.Approximate;
import org.opentaint.jvm.dataflow.approximations.ArgumentTypeContext;
import org.opentaint.jvm.dataflow.approximations.OpentaintNdUtil;

import java.util.concurrent.Callable;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Supplier;

import org.reactivestreams.Publisher;
import reactor.core.publisher.SynchronousSink;

/**
 * Dataflow approximation for reactor.core.publisher.Mono lambda-style operators.
 * Models that taint flows from the upstream Mono (this / first publisher arg)
 * through the lambda parameter and out as the resulting Mono.
 */
@Approximate(reactor.core.publisher.Mono.class)
public class Mono {

    // ===== Instance methods: this -> lambda input -> result =====

    public reactor.core.publisher.Mono map(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.block();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Mono.justOrEmpty(res);
    }

    public reactor.core.publisher.Mono mapNotNull(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.block();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Mono.justOrEmpty(res);
    }

    public reactor.core.publisher.Mono flatMap(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.block();
        Object res = fn.apply(upstream);
        return (reactor.core.publisher.Mono) res;
    }

    public reactor.core.publisher.Flux flatMapMany(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Flux.empty();
        Object upstream = self.block();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.from((Publisher) res);
    }

    public reactor.core.publisher.Flux flatMapIterable(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Flux.empty();
        Object upstream = self.block();
        Object res = fn.apply(upstream);
        return reactor.core.publisher.Flux.fromIterable((Iterable) res);
    }

    public reactor.core.publisher.Mono handle(@ArgumentTypeContext BiConsumer handler) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.block();
        // We can't easily construct a SynchronousSink, so model taint going into a Mono via just()
        final Object[] captured = new Object[1];
        SynchronousSink sink = new SynchronousSink() {
            @Override public reactor.util.context.Context currentContext() { return reactor.util.context.Context.empty(); }
            @Override public void complete() {}
            @Override public void error(Throwable e) {}
            @Override public void next(Object o) { captured[0] = o; }
        };
        handler.accept(upstream, sink);
        return reactor.core.publisher.Mono.justOrEmpty(captured[0]);
    }

    public reactor.core.publisher.Mono transform(@ArgumentTypeContext Function transformer) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object res = transformer.apply(self);
        return reactor.core.publisher.Mono.from((Publisher) res);
    }

    public reactor.core.publisher.Mono transformDeferred(@ArgumentTypeContext Function transformer) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object res = transformer.apply(self);
        return reactor.core.publisher.Mono.from((Publisher) res);
    }

    public reactor.core.publisher.Mono filterWhen(@ArgumentTypeContext Function fn) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object upstream = self.block();
        fn.apply(upstream);
        return self;
    }

    public reactor.core.publisher.Mono zipWith(reactor.core.publisher.Mono other) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object a = self.block();
        Object b = other == null ? null : other.block();
        return reactor.core.publisher.Mono.just(reactor.util.function.Tuples.of(a == null ? new Object() : a, b == null ? new Object() : b));
    }

    public reactor.core.publisher.Mono zipWith(reactor.core.publisher.Mono other, @ArgumentTypeContext BiFunction combinator) throws Throwable {
        reactor.core.publisher.Mono self = (reactor.core.publisher.Mono) (Object) this;
        if (OpentaintNdUtil.nextBool()) return self;
        Object a = self.block();
        Object b = other == null ? null : other.block();
        Object res = combinator.apply(a, b);
        return reactor.core.publisher.Mono.justOrEmpty(res);
    }

    // ===== Static factories (taint flows through supplier/callable invocation) =====

    public static reactor.core.publisher.Mono defer(@ArgumentTypeContext Supplier supplier) throws Throwable {
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object res = supplier.get();
        return (reactor.core.publisher.Mono) res;
    }

    public static reactor.core.publisher.Mono fromCallable(@ArgumentTypeContext Callable callable) throws Throwable {
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object res = callable.call();
        return reactor.core.publisher.Mono.justOrEmpty(res);
    }

    public static reactor.core.publisher.Mono fromSupplier(@ArgumentTypeContext Supplier supplier) throws Throwable {
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object res = supplier.get();
        return reactor.core.publisher.Mono.justOrEmpty(res);
    }

    public static reactor.core.publisher.Mono usingWhen(Publisher resourceSupplier,
                                                       @ArgumentTypeContext Function resourceClosure,
                                                       @ArgumentTypeContext Function asyncCleanup) throws Throwable {
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object resource = reactor.core.publisher.Mono.from(resourceSupplier).block();
        Object res = resourceClosure.apply(resource);
        if (asyncCleanup != null) {
            asyncCleanup.apply(resource);
        }
        return (reactor.core.publisher.Mono) res;
    }

    // ===== Static zip helpers (taint of any input flows into Tuple/result) =====

    public static reactor.core.publisher.Mono zip(reactor.core.publisher.Mono p1, reactor.core.publisher.Mono p2) throws Throwable {
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object a = p1 == null ? null : p1.block();
        Object b = p2 == null ? null : p2.block();
        return reactor.core.publisher.Mono.just(reactor.util.function.Tuples.of(a == null ? new Object() : a, b == null ? new Object() : b));
    }

    public static reactor.core.publisher.Mono zip(reactor.core.publisher.Mono p1, reactor.core.publisher.Mono p2,
                                                  @ArgumentTypeContext BiFunction combinator) throws Throwable {
        if (OpentaintNdUtil.nextBool()) return reactor.core.publisher.Mono.empty();
        Object a = p1 == null ? null : p1.block();
        Object b = p2 == null ? null : p2.block();
        Object res = combinator.apply(a, b);
        return reactor.core.publisher.Mono.justOrEmpty(res);
    }
}
