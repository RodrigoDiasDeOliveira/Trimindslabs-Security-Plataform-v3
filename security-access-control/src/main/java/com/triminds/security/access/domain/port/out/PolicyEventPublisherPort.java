package com.triminds.security.access.domain.port.out;

import com.triminds.security.shared.events.PolicyUpdatedEvent;

public interface PolicyEventPublisherPort {
    void publishPolicyUpdated(PolicyUpdatedEvent event);
}
