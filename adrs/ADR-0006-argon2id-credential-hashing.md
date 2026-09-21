# ADR-0006: Argon2id Standard for Credential Hashing

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-30
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
Algoritmos de hashing como MD5, SHA-1, SHA-256 simples e até BCrypt tradicional com baixo custo de iteração são vulneráveis a ataques de quebra de força bruta acelerados por GPUs paralelas e ASICs modernos.

### Decisão
Em conformidade com as diretrizes OWASP Password Storage Cheat Sheet e NIST SP 800-63B:
1. Adotar **Argon2id** (versão 1.3) como padrão obrigatório para o armazenamento de senhas no `security-identity`.
2. Parâmetros de produção calibrados:
   - **Memória ($m$)**: 65.536 KiB (64 MiB) por hash.
   - **Iterações ($t$)**: 3 iterações de tempo.
   - **Paralelismo ($p$)**: 4 threads.
   - **Salt**: 16 bytes gerados via `SecureRandom` criptográfico por credencial.
3. Migração transparente: hashes legados em BCrypt são re-hasheados automaticamente para Argon2id no primeiro login bem-sucedido do usuário.

---

## 🇺🇸 English

### Context
Legacy hashing algorithms are susceptible to offline brute-force and dictionary attacks powered by GPU clusters and custom ASICs.

### Decision
Standardize on **Argon2id** (memory-hard, resistant to side-channel and ASIC attacks) with 64 MB memory cost, 3 iterations, and 4 lanes. Legacy BCrypt passwords will be transparently upgraded upon successful authentication.

---

## 🇪🇸 Español

### Decisión
Adopción del estándar **Argon2id** para almacenamiento de contraseñas con 64 MB de memoria y 3 iteraciones, brindando máxima resistencia contra ataques por GPU/ASIC.
