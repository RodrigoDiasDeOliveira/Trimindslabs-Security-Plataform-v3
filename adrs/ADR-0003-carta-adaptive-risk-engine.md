# ADR-0003: Continuous Adaptive Risk and Trust Assessment (CARTA) Engine

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
Autenticação estática tradicional (login e senha isolados) é insuficiente para barrar ataques de credential stuffing, roubo de sessão e account takeover por nós de saída Tor e redes proxy residenciais.

### Decisão
Implementamos um **Motor de Risco Adaptativo Contínuo (CARTA)** no microsserviço `security-risk-engine`:
1. **Velocidade Geográfica**: Cálculo da distância euclidiana/haversine e tempo decorrido entre logins consecutivos (detecção de viagem impossível > 900 km/h).
2. **Reputação de IP**: Verificação em tempo real de nós de saída Tor, proxies anônimos e datacenters de scraping.
3. **Padrões Temporais & Heurísticas**: Desvios de horário habitual do usuário e picos de requisições por segundo.
4. **Respostas em Tempo Real**:
   - Risco < 35 (LOW): Acesso liberado sem fricção.
   - Risco 35–69 (MEDIUM): Desafio de Step-up MFA (FIDO2/WebAuthn).
   - Risco 70–89 (HIGH): Sessão degradada para somente leitura + alerta de segurança.
   - Risco >= 90 (CRITICAL): Bloqueio imediato + revogação de tokens e notificação SOC.

---

## 🇺🇸 English

### Context
Static single-factor and traditional authentication cannot reliably defend against sophisticated session hijacking, credential stuffing, and bot attacks.

### Decision
Deploy an adaptive CARTA engine evaluating behavioral heuristics, impossible travel velocity (>900 km/h), Tor exit nodes, and endpoint sensitivity in real time with dynamic step-up authentication.

---

## 🇪🇸 Español

### Decisión
Implementación del motor CARTA para evaluación continua del riesgo del usuario con escalamiento dinámico a autenticación multifactor (WebAuthn) y bloqueo en tiempo real ante anomalías de viaje imposible o nodos Tor.
