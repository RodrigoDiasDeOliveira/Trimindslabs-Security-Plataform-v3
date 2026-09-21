# ADR-0005: Multi-Tenancy Data Isolation, Reactor Context and ScopedValue

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
Durante a auditoria de código (Finding TSL-SEC-001 / CWE-488), identificou-se o uso de `ThreadLocal` em pipelines reativos do Spring WebFlux. Em sistemas reativos onde threads do Netty são recicladas continuamente entre requisições de diferentes clientes, o `ThreadLocal` causa vazamento catastrófico de dados entre tenants (Cross-Tenant Data Leakage e vulnerabilidades IDOR/BOLA).

### Decisão
1. **Banimento de ThreadLocal**: Proibido expressamente o uso de `ThreadLocal` para retenção de `tenant_id` e contexto de segurança em todo o ecossistema reativo.
2. **Reactor Context**: No WebFlux, propagar o contexto exclusivamente via `Mono.contextWrite(Context.of(TENANT_KEY, tenantId))`.
3. **Java 21 ScopedValue**: Em pipelines imperativos ou tarefas em Virtual Threads, adotar `ScopedValue.where(TENANT_CONTEXT, tenant).run(...)`.
4. **Isolamento no Banco de Dados**:
   - Políticas de Row-Level Security (RLS) no PostgreSQL com `SET LOCAL app.current_tenant_id = ?`.
   - Schemas segregados para tenants Enterprise Tier.

---

## 🇺🇸 English

### Context
Audit finding TSL-SEC-001 (CWE-488) revealed `ThreadLocal` usage across non-blocking Netty workers in Spring WebFlux, causing severe cross-tenant context bleeding.

### Decision
Strictly ban `ThreadLocal`. Enforce WebFlux `Reactor Context` across reactive streams and Java 21 `ScopedValue` for virtual thread execution, accompanied by PostgreSQL Row-Level Security (RLS).

---

## 🇪🇸 Español

### Decisión
Prohibición estricta de `ThreadLocal` en pipelines reactivos. Se adoptó `Reactor Context` y `ScopedValue` de Java 21 para garantizar aislamiento absoluto entre inquilinos junto a PostgreSQL RLS.
