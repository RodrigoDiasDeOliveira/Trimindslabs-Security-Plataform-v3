package com.triminds.security.identity.domain.port.out;

import java.util.UUID;

public interface OrganizationRepositoryPort {
    UUID createOrganization(String organizationKey, String displayName);
}
