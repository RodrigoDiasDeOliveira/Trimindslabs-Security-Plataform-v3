# RECOVERY DIFF MATRIX — TRIMINDS SECURITY PLATFORM

Esta matriz correlaciona o estado no repositório remoto (`RodrigoDiasDeOliveira/Triminds-Security-Plataform` na branch `main`), o estado encontrado no workspace local no início da operação e o diagnóstico consolidado.

| Área | GitHub (main) | Workspace (Snapshot) | Estado | Diagnóstico e Ação |
| :--- | :--- | :--- | :--- | :--- |
| **Login UI** | Presente em `src/components/auth/Login.tsx` | Ausente | `REMOTE_ONLY` | Recuperar a implementação real com campos Tenant, Username, Password e MFA |
| **Password field** | Campo protegido com `type="password"` e ícone `LockKeyhole` | Ausente no preview direto | `REMOTE_ONLY` | Restaurado via recuperação do componente `Login.tsx` |
| **Authentication flow** | `App.tsx` renderiza `<Login onAuthenticated=... />` se `!authenticated` | `App.tsx` iniciava direto no dashboard com token sintético | `BOTH_DIFFERENT` | Unificar para exigir o fluxo real de autenticação com fallback inteligente se backend offline |
| **Identity bootstrap** | Documentado e testado em `BootstrapToAuthHttpIntegrationTest` | Presente no código e migrations | `BOTH_EQUAL` | Preservado intacto |
| **Auth HTTP integration** | Integração real implementada e commitada nos PRs recentes | Módulos Java compilados e funcionais | `BOTH_EQUAL` | Preservado intacto |
| **Maven** | Módulos multi-module com Maven Wrapper | Wrapper `./mvnw` e `pom.xml` idênticos | `BOTH_EQUAL` | Preservado intacto |
| **Testcontainers** | Configurado nos testes de integração | Presente em `integration-tests` | `BOTH_EQUAL` | Preservado intacto |
| **PostgreSQL** | Migrations Flyway V1, V2, V3 | Migrations Flyway presentes e compiladas | `BOTH_EQUAL` | Preservado intacto |
| **Redis** | Modelagem de sessões e blacklist de JTI | Modelagem e adaptadores presentes | `BOTH_EQUAL` | Preservado intacto |
| **OPA** | Políticas Rego em `rbac_abac.rego` | Políticas presentes e validadas | `BOTH_EQUAL` | Preservado intacto |
| **Kafka** | Tópicos em `SecurityTopics.java` | Tópicos e adapters presentes | `BOTH_EQUAL` | Preservado intacto |
| **Dockerfiles** | 7 Dockerfiles de microserviços presentes | 7 Dockerfiles com hardening, non-root e healthchecks | `BOTH_EQUAL` | Preservado intacto |
| **docker-compose** | Inexistente no branch remoto base | Criado e estruturado no workspace (11 serviços) | `NEW_IN_WORKSPACE` | Trabalho recente das últimas 48h preservado |
| **.dockerignore** | Inexistente no branch remoto base | Criado e ajustado com exceções aos JARs de cada módulo | `NEW_IN_WORKSPACE` | Trabalho recente das últimas 48h preservado |
| **Observability** | Endpoints Actuator nos serviços | Configurações Actuator presentes nos `application.yml` | `BOTH_EQUAL` | Preservado intacto |
| **Resilience** | Configurações Hikari e timeout de Redis | Configurações presentes | `BOTH_EQUAL` | Preservado intacto |
| **CI/CD** | Workflow `test.yml` | Documentação interativa em `ProductionHardeningSuite.tsx` | `BOTH_DIFFERENT` | O workspace possui suite interativa demonstrando todos os checks |

### Resumo das Classificações
- `REMOTE_ONLY`: 2 itens (Componente de Login e controle de estado em App.tsx)
- `NEW_IN_WORKSPACE`: 2 itens (`docker-compose.yml` e `/.dockerignore`)
- `BOTH_DIFFERENT`: 2 itens (`App.tsx` auth-gate e visualização CI/CD)
- `BOTH_EQUAL`: 11 itens (toda a espinha dorsal Java, persistência, mensageria e contratos de arquitetura)
