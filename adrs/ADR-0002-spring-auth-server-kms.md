# ADR-0002: Spring Authorization Server Hardening with Cloud KMS

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
Durante a auditoria de segurança (Finding TSL-SEC-002), identificou-se que o serviço de autenticação utilizava par de chaves RSA efêmero gerado localmente em memória do pod a cada inicialização (`KeyPairGenerator.generateKeyPair()`). Esse padrão impedia o balanceamento de carga entre pods e causava invalidação de tokens em reinicializações.

### Decisão
1. Banir chaves privadas locais em memória e arquivos `.jks` locais em pods.
2. Integrar o `Spring Authorization Server` com **Cloud KMS / HashiCorp Vault** com HSM FIPS 140-3 Level 3.
3. Expor as chaves públicas pelo endpoint padronizado `/.well-known/jwks.json` com `kid` monotônico e rotação programada a cada 90 dias com período de carência de 7 dias para validação de tokens anteriores.

### Consequências
* **Segurança**: Chave privada nunca deixa o HSM/KMS.
* **Escala**: Todos os pods da malha validam tokens com consistência usando as chaves públicas do JWKS.

---

## 🇺🇸 English

### Context
Security audit finding TSL-SEC-002 detected ephemeral in-memory RSA key generation during startup. This broke multi-replica scaling and invalidated active user sessions during container redeployments.

### Decision
Migrate JWKS key management to Cloud KMS / Vault with automated 90-day asymmetric RS256 key rotation and standard `/.well-known/jwks.json` discovery endpoints.

---

## 🇪🇸 Español

### Contexto y Decisión
Se prohibió la generación de llaves RSA efímeras en memoria de pod. La firma de tokens se delegó a Cloud KMS/Vault con rotación programada y exposición pública mediante endpoint JWKS.
