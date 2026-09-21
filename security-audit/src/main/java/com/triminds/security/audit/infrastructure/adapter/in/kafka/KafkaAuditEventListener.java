package com.triminds.security.audit.infrastructure.adapter.in.kafka;

import com.triminds.security.audit.domain.port.in.AppendAuditEventUseCase;
import com.triminds.security.shared.domain.TenantId;
import com.triminds.security.shared.domain.UserId;
import com.triminds.security.shared.events.AuditEventMessage;
import com.triminds.security.shared.events.SecurityTopics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

/**
 * Kafka Event Listener for asynchronous immutable audit ingestion.
 */
@Component
public class KafkaAuditEventListener {

    private static final Logger log = LoggerFactory.getLogger(KafkaAuditEventListener.class);

    private final AppendAuditEventUseCase appendAuditEventUseCase;

    public KafkaAuditEventListener(AppendAuditEventUseCase appendAuditEventUseCase) {
        this.appendAuditEventUseCase = appendAuditEventUseCase;
    }

    @KafkaListener(topics = SecurityTopics.AUDIT_LOG_APPEND, groupId = "${spring.kafka.consumer.group-id:audit-ingestion}")
    public void onAuditEvent(AuditEventMessage event) {
        log.info("Received AuditEventMessage for tenant {}, action: {}", event.tenantId(), event.action());
        appendAuditEventUseCase.appendEvent(
                TenantId.of(event.tenantId()),
                UserId.of(event.actorId()),
                event.action(),
                event.resource(),
                event.status(),
                event.payloadJson(),
                event.clientIp()
        );
    }
}
