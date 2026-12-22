# Triminds Security Layer (TSL) — Zero Trust Enterprise Platform

[![Zero Trust](https://img.shields.io/badge/Security-Zero%20Trust%20v2.4-blue.svg)](#)
[![Java](https://img.shields.io/badge/Java-21%20LTS-orange.svg)](#)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3-green.svg)](#)
[![Architecture](https://img.shields.io/badge/Architecture-Hexagonal%20Ports%20%26%20Adapters-purple.svg)](#)
[![i18n](https://img.shields.io/badge/i18n-PT%20%7C%20EN%20%7C%20ES-brightgreen.svg)](#)

<div align="center">
  <img src="docs/architecture-overview.jpg" alt="Triminds Security Layer - Zero Trust & Hexagonal Architecture" width="100%" />
  <p><em>Triminds Security Layer (TSL) — Zero Trust architecture, adaptive risk evaluation and tamper-evident audit capabilities</em></p>
</div>

---

## 🌐 Idiomas / Languages / Idiomas

- [🇧🇷 Português](#-português)
- [🇺🇸 English](#-english)
- [🇪🇸 Español](#-español)

---

## 🇧🇷 Português

### Visão Geral

O **Triminds Security Layer (TSL)** é uma plataforma corporativa de segurança em consolidação para produção, baseada em **Zero Trust**, **Java 21**, **Spring Boot 3**, **Open Policy Agent (OPA)**, **Redis** e **Apache Kafka**.

A arquitetura é organizada em módulos com separação de domínio e adaptadores. O objetivo é fornecer mecanismos para autenticação, isolamento multitenant, avaliação de políticas, avaliação contextual de risco e auditoria criptograficamente encadeada.

### Estado de maturidade

O projeto está em **consolidação pré-produção**. A classificação não implica que todos os fluxos estejam prontos para operação corporativa.

Já existem implementações de backend para autenticação, identidade, controle de acesso, política, risco e auditoria. O console frontend ainda contém componentes de demonstração/simulação que estão sendo progressivamente substituídos ou explicitamente separados da funcionalidade operacional.

### Principais pilares

1. **Zero Trust & Identidade** — JWT RS256, JWKS e integração de gerenciamento de chaves.
2. **Isolamento Multitenant** — contexto de tenant com Reactor Context e ScopedValue.
3. **Controle de Acesso** — RBAC/ABAC e avaliação orientada por políticas.
4. **Risco Adaptativo** — motor CARTA para sinais contextuais e anomalias.
5. **Auditoria Tamper-Evident** — cadeia de hashes SHA-256 com controle de sequência por tenant.
6. **Service-Boundary Authorization** — serviços de identidade e acesso validam tokens independentemente e derivam tenant, identidade e autoridade do JWT.
7. **Internacionalização** — suporte PT/EN/ES no console e documentação.

### Estrutura de módulos

    Triminds-Security-Layer/
    ├── security-gateway/          # Gateway, JWT validation and rate limiting
    ├── security-auth/             # Authentication, token minting and JWKS
    ├── security-identity/         # Identity lifecycle, MFA and Argon2id
    ├── security-access-control/   # Tenant-scoped access rules
    ├── security-policy-engine/    # Policy evaluation and cache invalidation
    ├── security-risk-engine/      # CARTA risk evaluation
    ├── security-audit/            # Tamper-evident SHA-256 audit chain
    └── shared/                    # Domain values, context and contracts

### Decisões de Arquitetura (ADRs)

- [ADR-0001: Arquitetura Hexagonal (Ports & Adapters)](adrs/ADR-0001-hexagonal-architecture.md)
- [ADR-0002: Hardening do Spring Authorization Server com KMS](adrs/ADR-0002-spring-auth-server-kms.md)
- [ADR-0003: Motor CARTA de Risco Adaptativo](adrs/ADR-0003-carta-adaptive-risk-engine.md)
- [ADR-0004: Assinatura RS256, Rotação JWKS e Revogação](adrs/ADR-0004-jwt-rs256-jwks-rotation.md)
- [ADR-0005: Isolamento Multitenant e ScopedValue](adrs/ADR-0005-multi-tenancy-data-isolation.md)
- [ADR-0006: Argon2id para Credenciais](adrs/ADR-0006-argon2id-credential-hashing.md)
- [ADR-0007: Cadeia de Auditoria SHA-256](adrs/ADR-0007-cryptographic-hash-chain-audit.md)
- [ADR-0008: Internacionalização PT/EN/ES](adrs/ADR-0008-i18n-multi-language-support.md)
- [ADR-0009: Service-Boundary Authorization e Tenant Authority](adrs/ADR-0009-service-boundary-authorization.md)

---

## 🇺🇸 English

### Project Overview

**Triminds Security Layer (TSL)** is an enterprise security platform under **pre-production consolidation**, based on **Zero Trust**, **Java 21**, **Spring Boot 3**, **Open Policy Agent (OPA)**, **Redis**, and **Apache Kafka**.

The architecture separates domain logic from infrastructure adapters and provides mechanisms for authentication, tenant isolation, policy evaluation, contextual risk evaluation, and tamper-evident audit trails.

### Maturity status

TSL is currently in **pre-production consolidation**. This status does not imply that every operational flow is production-ready.

The repository contains backend implementations for authentication, identity, access control, policy, risk, and audit. The frontend console still includes demonstration/simulation components that are being progressively replaced or explicitly separated from operational functionality.

For the local Docker Compose setup, see [the deployment guide](docs/deployment/local-compose.md).

### Core architectural pillars

1. **Zero Trust & Identity** — RS256 JWT, JWKS and managed key integration.
2. **Multi-Tenant Isolation** — tenant context using Reactor Context and ScopedValue.
3. **Access Control** — RBAC/ABAC and policy-oriented authorization.
4. **Adaptive Risk** — CARTA-oriented contextual risk signals.
5. **Tamper-Evident Audit** — SHA-256 hash chain with tenant sequence control.
6. **Service-Boundary Authorization** — identity and access-control services independently validate tokens and derive tenant, identity and authority from JWT claims.
7. **Internationalization** — PT/EN/ES support.

### Architectural Decision Records

- [ADR-0001: Hexagonal Architecture](adrs/ADR-0001-hexagonal-architecture.md)
- [ADR-0002: Spring Authorization Server Hardening with KMS](adrs/ADR-0002-spring-auth-server-kms.md)
- [ADR-0003: CARTA Adaptive Risk Engine](adrs/ADR-0003-carta-adaptive-risk-engine.md)
- [ADR-0004: RS256, JWKS Rotation and Revocation](adrs/ADR-0004-jwt-rs256-jwks-rotation.md)
- [ADR-0005: Multi-Tenancy and Scoped Values](adrs/ADR-0005-multi-tenancy-data-isolation.md)
- [ADR-0006: Argon2id Credential Hashing](adrs/ADR-0006-argon2id-credential-hashing.md)
- [ADR-0007: SHA-256 Audit Hash Chain](adrs/ADR-0007-cryptographic-hash-chain-audit.md)
- [ADR-0008: Multi-Language Support](adrs/ADR-0008-i18n-multi-language-support.md)
- [ADR-0009: Service-Boundary Authorization and Tenant Authority](adrs/ADR-0009-service-boundary-authorization.md)

---

## 🇪🇸 Español

### Descripción General

**Triminds Security Layer (TSL)** es una plataforma de seguridad corporativa en **consolidación preproducción**, basada en **Zero Trust**, **Java 21**, **Spring Boot 3**, **Open Policy Agent (OPA)**, **Redis** y **Apache Kafka**.

La arquitectura separa la lógica de dominio de los adaptadores de infraestructura y proporciona mecanismos para autenticación, aislamiento multi-tenant, evaluación de políticas, evaluación contextual de riesgo y auditoría criptográficamente encadenada.

### Estado de madurez

TSL se encuentra actualmente en **consolidación preproducción**. Este estado no significa que todos los flujos operativos estén listos para producción.

El repositorio contiene implementaciones backend para autenticación, identidad, control de acceso, políticas, riesgo y auditoría. El frontend todavía contiene componentes de demostración/simulación que están siendo sustituidos progresivamente o separados explícitamente de la funcionalidad operativa.

### Pilares principales

1. **Zero Trust e Identidad** — JWT RS256, JWKS e integración con gestión de claves.
2. **Aislamiento Multi-Tenant** — contexto de tenant mediante Reactor Context y ScopedValue.
3. **Control de Acceso** — RBAC/ABAC y autorización orientada a políticas.
4. **Riesgo Adaptativo** — señales contextuales orientadas a CARTA.
5. **Auditoría Tamper-Evident** — cadena SHA-256 con control de secuencia por tenant.
6. **Autorización en el límite del servicio** — los servicios de identidad y acceso validan los tokens de forma independiente y derivan tenant, identidad y autoridad de los claims JWT.
7. **Internacionalización** — soporte PT/EN/ES.

---

### Licença / License

License status: verify the repository license file before distribution.

Triminds Security Layer • Enterprise Security Engineering Platform.


## ADR index and version identity

See [adrs/README.md](adrs/README.md). The V2 and V3 repositories have overlapping decision text but different source trees; this README does not declare a canonical successor. Preserve both histories until the intended relationship is explicitly decided.
