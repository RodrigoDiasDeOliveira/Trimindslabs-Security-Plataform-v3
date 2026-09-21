package com.triminds.security.risk.domain.port.out;

import com.triminds.security.shared.domain.UserId;

import java.time.Instant;
import java.util.Optional;

public interface RiskProfileStorePort {
    record UserLocationHistory(String lastIp, double latitude, double longitude, Instant timestamp) {}

    Optional<UserLocationHistory> getLastLocation(UserId userId);
    void updateLocation(UserId userId, String ip, double lat, double lon, Instant timestamp);
    long recordAndGetVelocity(UserId userId);
}
