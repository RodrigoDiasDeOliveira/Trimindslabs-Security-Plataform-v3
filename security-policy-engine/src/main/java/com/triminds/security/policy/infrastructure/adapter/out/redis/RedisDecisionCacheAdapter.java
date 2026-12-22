package com.triminds.security.policy.infrastructure.adapter.out.redis;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.triminds.security.policy.domain.model.PolicyDecision;
import com.triminds.security.policy.domain.port.out.DecisionCachePort;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Component
public class RedisDecisionCacheAdapter implements DecisionCachePort {

    private static final String CACHE_KEY_PREFIX = "decision:";
    private static final int SCAN_COUNT = 500;

    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;

    public RedisDecisionCacheAdapter(StringRedisTemplate redisTemplate, ObjectMapper objectMapper) {
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
    }

    @Override
    public Optional<PolicyDecision> get(String cacheKey) {
        String cachedDecision = redisTemplate.opsForValue().get(cacheKey);
        if (cachedDecision == null) {
            return Optional.empty();
        }

        try {
            return Optional.of(objectMapper.readValue(cachedDecision, PolicyDecision.class));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Unable to deserialize cached policy decision", e);
        }
    }

    @Override
    public void put(String cacheKey, PolicyDecision decision, long ttlSeconds) {
        if (ttlSeconds <= 0) {
            throw new IllegalArgumentException("Policy decision cache TTL must be positive");
        }

        try {
            String serializedDecision = objectMapper.writeValueAsString(decision);
            redisTemplate.opsForValue().set(cacheKey, serializedDecision, Duration.ofSeconds(ttlSeconds));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Unable to serialize policy decision for cache", e);
        }
    }

    @Override
    public void evictAllForTenant(String tenantId) {
        String canonicalTenantId = UUID.fromString(tenantId).toString();
        byte[] keyPattern = (CACHE_KEY_PREFIX + canonicalTenantId + ":*").getBytes(StandardCharsets.UTF_8);
        ScanOptions scanOptions = ScanOptions.scanOptions().match(keyPattern).count(SCAN_COUNT).build();

        redisTemplate.execute((RedisCallback<Void>) connection -> {
            List<byte[]> batch = new ArrayList<>(SCAN_COUNT);
            try (Cursor<byte[]> keys = connection.keyCommands().scan(scanOptions)) {
                while (keys.hasNext()) {
                    batch.add(keys.next());
                    if (batch.size() == SCAN_COUNT) {
                        connection.keyCommands().del(batch.toArray(byte[][]::new));
                        batch.clear();
                    }
                }
            }
            if (!batch.isEmpty()) {
                connection.keyCommands().del(batch.toArray(byte[][]::new));
            }
            return null;
        });
    }

    @Override
    public void evict(String cacheKey) {
        redisTemplate.delete(cacheKey);
    }
}
