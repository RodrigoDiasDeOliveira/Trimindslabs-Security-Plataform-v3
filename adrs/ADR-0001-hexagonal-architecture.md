# ADR-0001: Hexagonal Architecture (Ports and Adapters)

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
O Triminds Security Layer é o núcleo de autenticação, autorização e auditoria para múltiplos tenants em alta escala. Para desacoplar a lógica de segurança de frameworks externos (Spring, bancos relacionais, mensageria Kafka, OPA), precisávamos de um padrão que isolasse o modelo de domínio contra dependências tecnológicas diretas.

### Decisão
Adotamos a **Arquitetura Hexagonal (Ports and Adapters)** em todos os microsserviços do TSL:
- **Domínio (Core)**: Entidades imutáveis, regras de negócio puras em Java 21, sem anotações de infraestrutura.
- **Portas (Ports)**: Interfaces Java que definem as entradas (`Inbound Ports` como casos de uso) e saídas (`Outbound Ports` como repositórios e clientes de mensageria).
- **Adaptadores (Adapters)**: Implementações tecnológicas (Spring WebFlux Controllers, PostgreSQL R2DBC Repositories, Kafka Event Publishers, OPA HTTP Adapters).

### Consequências
* **Positivas**: Testabilidade com 100% de cobertura unitária no core sem subir contexto Spring; flexibilidade para trocar mensageria ou banco de dados sem alterar a regra de autorização.
* **Mitigações**: Criação de mapeadores de DTO explicitados para impedir vazamento de modelos de infraestrutura para o domínio.

---

## 🇺🇸 English

### Context
The Triminds Security Layer serves as the critical security boundary across distributed tenants. Coupling domain security policies directly to Spring frameworks, Kafka, or SQL databases introduces security rigidity and complicates forensic auditing.

### Decision
We standardize on **Hexagonal Architecture (Ports and Adapters)**:
- **Core Domain**: Pure Java 21 models with zero framework dependencies.
- **Ports**: Clean contract interfaces for driving (inbound) and driven (outbound) interactions.
- **Adapters**: Isolated infrastructure implementations (WebFlux REST adapters, Redis cache adapters, Kafka audit publishers).

### Consequences
* **Positive**: Domain rules can be tested in sub-millisecond isolation; security contracts remain immutable across infrastructure changes.
* **Trade-off**: Requires strict DTO mapping layers between external boundaries and internal domains.

---

## 🇪🇸 Español

### Contexto
El sistema de seguridad de Triminds maneja autenticación y control de acceso multi-inquilino de alta velocidad. Se requería evitar el acoplamiento rígido con frameworks externos para facilitar la auditoría y mantenimiento.

### Decisión
Adoptamos **Arquitectura Hexagonal (Puertos y Adaptadores)** en toda la solución para aislar completamente el núcleo de negocio de los detalles de infraestructura.
