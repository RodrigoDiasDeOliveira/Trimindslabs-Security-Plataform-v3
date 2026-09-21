# RECOVERY MANIFEST — TRIMINDS SECURITY PLATFORM

**Timestamp**: 2026-09-21T07:56:00Z / 2026-09-21 00:56 (Local)
**Snapshot Archive**: `Triminds-Security-Plataform-Recovery-20260921-0756.zip` (Tamanho: ~1.9 MB)
**Snapshot Directory**: `/tmp/recovery-snapshot/`
**Repositório Remoto**: `RodrigoDiasDeOliveira/Triminds-Security-Plataform`
**Branch Remota Base**: `main` (Head Commit: `091ad2f507b97a8d42c1a6671ddb7bc5d018435d` - *Merge PR #10 from RodrigoDiasDeOliveira/phase/real-bootstrap-auth-http-e2e*)

---

## 1. Estado do Workspace no Momento do Snapshot

- **Controle de Versão Local**: O container de sandbox não possui metadados Git locais (`.git: not found`). O estado do workspace preserva o código e os arquivos produzidos durante os ciclos de desenvolvimento da plataforma.
- **Ambiente de Runtime**: 
  - Java: OpenJDK / Temurin 21 disponível via Maven Wrapper (`./mvnw`).
  - Node.js: v20+ com Vite e React 18.
  - Docker Engine / Docker Compose CLI: Indisponível no container do agente (`docker: not found`).

---

## 2. Inventário de Arquivos do Snapshot

- **Total de Módulos Preservados**:
  1. `shared`
  2. `security-identity`
  3. `security-auth`
  4. `security-access-control`
  5. `security-policy-engine`
  6. `security-risk-engine`
  7. `security-audit`
  8. `integration-tests`
- **Infraestrutura e DevOps Preservados**:
  - `docker-compose.yml` (Topologia completa de 11 serviços: 4 infra + 7 microserviços)
  - `/.dockerignore` (Regras de exclusão e inclusão cirúrgica de JARs pré-compilados)
  - `7 Dockerfiles` (Multi-stage/runtime em cada módulo, não-root 10001:10001, JVM container flags, healthchecks)
  - Políticas OPA: `security-policy-engine/src/main/resources/policies/rbac_abac.rego`
  - Migrations Flyway: V1, V2 e V3 nos módulos de persistência (`identity`, `access`, `audit`)
- **Frontend Preservado**:
  - Toda a suite `src/` com componentes de auditoria, topologia, sandboxes interativas dos motores de segurança, i18n e utilitários.

---

## 3. Discrepância Crítica Identificada (Login / Autenticação)

- No GitHub (`main`), o commit `091ad2f50` possui:
  - `src/components/auth/Login.tsx` (Tela com Tenant ID, Username, Password e suporte a MFA).
  - `src/App.tsx` que exige autenticação antes de liberar o acesso às abas da plataforma:
    ```tsx
    if (!authenticated) {
      return <Login onAuthenticated={(token) => { setActiveJwtToken(token); setAuthenticated(true); }} />;
    }
    ```
- No workspace atual, a pasta `src/components/auth/Login.tsx` estava ausente e `App.tsx` estava configurado para inicializar com um token mintado estático, omitindo os campos de login e senha no Preview.
- O snapshot atual salvou com precisão essa condição antes de qualquer restauração ou modificação.
