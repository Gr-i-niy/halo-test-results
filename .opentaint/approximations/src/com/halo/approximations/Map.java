package com.halo.approximations;

import org.opentaint.ir.approximation.annotation.Approximate;
import org.opentaint.jvm.dataflow.approximations.ArgumentTypeContext;
import org.opentaint.jvm.dataflow.approximations.OpentaintNdUtil;

import java.util.function.Function;

/**
 * Dataflow approximation for java.util.Map#computeIfAbsent.
 * Taint of the key flows through the mapping function into the value, and the
 * returned value is the computed/existing value.
 */
@Approximate(java.util.Map.class)
public class Map {

    public Object computeIfAbsent(Object key, @ArgumentTypeContext Function mappingFunction) throws Throwable {
        java.util.Map self = (java.util.Map) (Object) this;
        if (OpentaintNdUtil.nextBool()) {
            return self.get(key);
        }
        Object computed = mappingFunction.apply(key);
        self.put(key, computed);
        return computed;
    }
}
