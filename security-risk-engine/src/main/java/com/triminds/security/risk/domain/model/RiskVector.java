package com.triminds.security.risk.domain.model;

public record RiskVector(
        String vectorType, // IMPOSSIBLE_TRAVEL, IP_REPUTATION, VELOCITY_ANOMALY, UNUSUAL_HOURS, DEVICE_DRIFT
        int impactScore,
        String description
) {}
