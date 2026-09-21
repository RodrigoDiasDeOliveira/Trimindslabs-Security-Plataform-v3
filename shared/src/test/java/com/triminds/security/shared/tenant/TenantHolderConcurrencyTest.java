package com.triminds.security.shared.tenant;

import com.triminds.security.shared.domain.SecurityRole;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.Collections;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class TenantHolderConcurrencyTest {

    @Test
    @DisplayName("ScopedValue guarantees zero cross-tenant context bleeding under concurrent load")
    void testScopedValueConcurrentIsolation() throws InterruptedException, ExecutionException {
        int threadCount = 64;
        int iterationsPerThread = 100;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch startLatch = new CountDownLatch(1);
        AtomicInteger successCounter = new AtomicInteger(0);

        Future<?>[] futures = new Future<?>[threadCount];

        for (int i = 0; i < threadCount; i++) {
            final int threadId = i;
            futures[i] = executor.submit(() -> {
                try {
                    startLatch.await(); // Synchronize start for maximum concurrency
                    for (int j = 0; j < iterationsPerThread; j++) {
                        TenantId expectedTenant = TenantId.of(new UUID(threadId + 1, j + 1));
                        UserId expectedUser = UserId.of(new UUID(threadId + 1000, j + 1));
                        TenantContext context = TenantContext.of(expectedTenant, expectedUser, Set.of(SecurityRole.STANDARD_USER));

                        TenantHolder.runWithTenant(context, () -> {
                            Optional<TenantContext> currentOpt = TenantHolder.currentScoped();
                            if (currentOpt.isEmpty()) {
                                throw new IllegalStateException("Scoped context missing!");
                            }
                            TenantContext current = currentOpt.get();
                            if (!current.tenantId().equals(expectedTenant) || !current.userId().equals(expectedUser)) {
                                throw new IllegalStateException("Cross-tenant leakage detected! Expected: " + expectedTenant + ", Actual: " + current.tenantId());
                            }
                            successCounter.incrementAndGet();
                        });
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
        }

        startLatch.countDown();

        for (Future<?> f : futures) {
            f.get();
        }

        executor.shutdown();
        assertThat(executor.awaitTermination(5, TimeUnit.SECONDS)).isTrue();
        assertThat(successCounter.get()).isEqualTo(threadCount * iterationsPerThread);
    }

    @Test
    @DisplayName("ScopedValue is empty outside of bound execution block")
    void testScopedValueEmptyOutsideContext() {
        assertThat(TenantHolder.currentScoped()).isEmpty();
    }

    @Test
    @DisplayName("Reactor Context properly propagates and isolates tenant in reactive streams")
    void testReactorContextPropagation() {
        TenantId tenant1 = TenantId.of(UUID.randomUUID());
        UserId user1 = UserId.of(UUID.randomUUID());
        TenantContext ctx1 = TenantContext.of(tenant1, user1, Collections.emptySet());

        Mono<TenantId> reactivePipeline = TenantHolder.currentReactive()
                .map(TenantContext::tenantId);

        StepVerifier.create(reactivePipeline.contextWrite(TenantHolder.withTenant(ctx1)))
                .expectNext(tenant1)
                .verifyComplete();
    }
}
