# ADR-0007: Tamper-Evident SHA-256 Monotonic Audit Hash Chain

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
Registros normais de auditoria em banco de dados relacional comum estão sujeitos a adulteração silenciosa por DBAs maliciosos ou atacantes que obtenham privilégios elevados. Além disso, sob alta concorrência multithread, escritas simultâneas de log sem sincronização geram bifurcações ou quebras na sequência de encadeamento criptográfico.

### Decisão
1. **Encadeamento Monotônico SHA-256**: Cada entrada de log $E_n$ calcula:
   $$\text{hash}_n = \text{SHA-256}(\text{sequence}_n \parallel \text{timestamp}_n \parallel \text{actor}_n \parallel \text{action}_n \parallel \text{payload}_n \parallel \text{hash}_{n-1})$$
2. **Lock Pessimista por Tenant**: As operações de inserção de log no `security-audit` utilizam locks granulares no nível do tenant para evitar condições de corrida sem degradar a performance global do cluster.
3. **Assinatura de Âncoras Periódicas**: A cada 100 blocos, uma âncora de integridade com raiz Merkle é assinada com chave privada HSM e replicada para armazenamento imutável WORM (Write Once, Read Many).

---

## 🇺🇸 English

### Context
Standard database audit logs can be covertly mutated by compromised database accounts. Concurrently appended audit records can also cause hash divergence without strict monotonic serialization.

### Decision
Implement a tamper-evident SHA-256 cryptographic audit chain with pessimistic tenant-scoped database locking, preventing race conditions while enabling automated forensic verification.

---

## 🇪🇸 Español

### Decisión
Implementación de una cadena criptográfica de auditoría basada en SHA-256 monotónico con bloqueo pesimista por inquilino, garantizando un registro append-only inviolable y verificable forensemente.
