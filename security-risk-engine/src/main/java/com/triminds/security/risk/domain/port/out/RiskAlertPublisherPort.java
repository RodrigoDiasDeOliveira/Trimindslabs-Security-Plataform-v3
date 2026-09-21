package com.triminds.security.risk.domain.port.out;

import com.triminds.security.shared.events.RiskAlertEvent;

public interface RiskAlertPublisherPort {
    void publishRiskAlert(RiskAlertEvent event);
}
