package com.triminds.security.gateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.cloud.gateway.filter.FilterDefinition;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.route.RouteDefinition;
import org.springframework.cloud.gateway.route.RouteDefinitionLocator;
import org.springframework.cloud.gateway.route.RouteLocator;
import reactor.core.publisher.Flux;

import java.time.Duration;
import java.util.Map;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class GatewayRateLimitConfigurationTest {

    @Autowired
    private RouteLocator routeLocator;

    @Autowired
    private RouteDefinitionLocator routeDefinitionLocator;

    @Test
    void everyGatewayRouteHasAnActiveRateLimitFilter() {
        Map<String, RouteDefinition> definitions = routeDefinitionLocator.getRouteDefinitions()
                .collectMap(RouteDefinition::getId)
                .block(Duration.ofSeconds(10));
        Map<String, Route> routes = Flux.from(routeLocator.getRoutes())
                .collectMap(Route::getId, Function.identity())
                .block(Duration.ofSeconds(10));

        assertThat(definitions).isNotNull();
        assertThat(routes).isNotNull();
        assertThat(definitions.keySet()).containsExactlyInAnyOrder(
                "auth-public",
                "auth-service",
                "identity-public",
                "identity-service",
                "access-control-service",
                "policy-service",
                "risk-service",
                "audit-service");
        assertThat(routes.keySet()).containsExactlyInAnyOrderElementsOf(definitions.keySet());
        definitions.values().forEach(definition -> {
            FilterDefinition rateLimitFilter = definition.getFilters().stream()
                    .filter(filter -> "RequestRateLimiter".equals(filter.getName()))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Missing rate limiter for " + definition.getId()));
            String expectedResolver = "auth-public".equals(definition.getId())
                    || "identity-public".equals(definition.getId())
                    ? "#{@anonymousIpKeyResolver}"
                    : "#{@robustKeyResolver}";
            assertThat(rateLimitFilter.getArgs())
                    .as("rate-limit resolver for route %s", definition.getId())
                    .containsEntry("key-resolver", expectedResolver);
        });
    }
}
