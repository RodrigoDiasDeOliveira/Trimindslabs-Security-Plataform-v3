package com.triminds.security.shared.tenant;

import reactor.core.publisher.Mono;
import reactor.util.context.Context;

import java.util.Optional;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Hardened Multi-Tenant Context Provider.
 * <p>
 * Eliminates Cross-Tenant Data Leakage (CWE-488 / CWE-404) in non-blocking Netty / WebFlux
 * and Java 21 Virtual Threads by using:
 * 1. Java 21 ScopedValue for structured concurrency execution
 * 2. Project Reactor Context (ContextView) for reactive Mono/Flux pipelines
 */
public final class TenantHolder {

    public static final String CONTEXT_KEY = "TRIMINDS_TENANT_CTX";

    // Java 21 ScopedValue for synchronous / virtual thread isolation
    private static final ScopedValue<TenantContext> SCOPED_CTX = ScopedValue.newInstance();

    private TenantHolder() {
        // Prevent instantiation
    }

    /**
     * Executes a callable within an immutable ScopedValue boundary (Java 21).
     */
    public static <T> T callWithTenant(TenantContext context, Supplier<T> supplier) {
        try {
            return ScopedValue.where(SCOPED_CTX, context).call(supplier::get);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("Scoped execution failed", e);
        }
    }

    /**
     * Executes a runnable within an immutable ScopedValue boundary (Java 21).
     */
    public static void runWithTenant(TenantContext context, Runnable runnable) {
        ScopedValue.where(SCOPED_CTX, context).run(runnable);
    }

    /**
     * Obtains the synchronous TenantContext if currently bound in a ScopedValue scope.
     */
    public static Optional<TenantContext> currentScoped() {
        if (SCOPED_CTX.isBound()) {
            return Optional.of(SCOPED_CTX.get());
        }
        return Optional.empty();
    }

    /**
     * Reactive transformer to enrich Reactor pipeline Context with the given TenantContext.
     */
    public static Function<Context, Context> withTenant(TenantContext tenant) {
        return context -> context.put(CONTEXT_KEY, tenant);
    }

    /**
     * Resolves the current TenantContext reactively from the subscriber's Reactor Context.
     */
    public static Mono<TenantContext> currentReactive() {
        return Mono.deferContextual(ctx -> {
            if (ctx.hasKey(CONTEXT_KEY)) {
                return Mono.just(ctx.get(CONTEXT_KEY));
            }
            return Mono.empty();
        });
    }

    /**
     * Requires current TenantContext reactively, failing with SecurityException if absent.
     */
    public static Mono<TenantContext> requireReactive() {
        return currentReactive()
                .switchIfEmpty(Mono.error(new SecurityException("Unauthenticated or missing tenant context in reactive stream")));
    }
}
