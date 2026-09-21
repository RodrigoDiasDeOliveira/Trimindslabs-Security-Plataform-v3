# ADR-0004: RS256 JWT Token Issuance, JWKS Rotation and Redis Blacklisting

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
Tokens JWT assinados com chaves simétricas (HS256) exigem o compartilhamento do segredo em todos os microsserviços da malha, criando um ponto único de falha caso um serviço seja comprometido. Além disso, tokens JWT puros não suportam revogação imediata antes da expiração do TTL.

### Decisão
1. **Assinatura Assimétrica RS256 / EdDSA**: Apenas o `security-auth` possui acesso à chave privada. Todos os outros serviços validam tokens usando a chave pública obtida via JWKS com cache local em memória (máximo 15 minutos).
2. **TTL Curto**: Access tokens emitidos com validade de 15 minutos (900 segundos).
3. **Blacklist Distribuída com Redis**: Toda revogação (logout, alteração de senha, detecção de fraude) registra o `jti` (JWT ID) no Redis com TTL idêntico ao tempo restante do token.
4. **Validação no Gateway**: O Spring Cloud Gateway consulta a blacklist em Redis antes de encaminhar a requisição para os serviços internos.

---

## 🇺🇸 English

### Context
Symmetric HS256 JWT architectures force shared secrets across microservices. Furthermore, stateless JWTs lack instant revocation mechanisms.

### Decision
Standardize on asymmetric RS256/EdDSA JWT issuance via JWKS with 15-minute TTL and distributed Redis-backed `jti` blacklisting at the ingress gateway.

---

## 🇪🇸 Español

### Decisión
Adopción de firma asimétrica RS256 mediante endpoint JWKS público, tiempo de vida (TTL) de 15 minutos para tokens de acceso y lista negra distribuida en Redis para revocación instantánea en el Gateway.
