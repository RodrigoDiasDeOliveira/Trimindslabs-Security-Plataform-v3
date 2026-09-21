# ADR-0008: Multi-Language Support (i18n) for Enterprise Console and Documentation

* **Status:** Accepted (Aceito / Aceptado)
* **Date:** 2026-08-31
* **Deciders:** Architecture & Security Council (Triminds)
* **Languages / Idiomas:** 🇧🇷 PT | 🇺🇸 EN | 🇪🇸 ES

---

## 🇧🇷 Português

### Contexto
O Triminds Security Layer é utilizado por equipes globais de SecOps, engenharia e conformidade em operações no Brasil, Estados Unidos e América Latina. Para assegurar operação fluida, redução de erros humanos e facilidade de auditoria regulatória, tornou-se mandatória a capacidade de alternar instantaneamente entre os idiomas Português (Brasil), Inglês e Espanhol, tanto na interface gráfica quanto na documentação de repositório (README e ADRs).

### Decisão
1. **Estrutura Tipada de i18n (`src/types/i18n.ts`)**:
   - Definição da união literal `SupportedLanguage = 'pt' | 'en' | 'es'`.
   - Interface `Translations` estruturada por módulos funcionais (`common`, `navbar`, `summary`, `findings`, `topology`, `gateway`, `opa`, `risk`, `auditChain`, `identity`, `authStudio`, `devops`, `footer`).
2. **Camada de Provedor Reativo (`LanguageContext.tsx`)**:
   - Persistência da preferência em `localStorage` (`triminds_lang`).
   - Detecção inteligente do idioma padrão do navegador com fallback seguro.
   - Sincronização do atributo `<html lang="...">` no DOM para acessibilidade e leitores de tela.
3. **Controle de UI no Console Principal (`Navbar.tsx`)**:
   - Botão seletor de idiomas responsivo com bandeiras e identificadores (`🇧🇷 PT`, `🇺🇸 EN`, `🇪🇸 ES`), sem necessidade de recarregar a página.
4. **Documentação Multi-idioma no Repositório**:
   - Todos os ADRs e o `README.md` contêm versões integrais em Português, Inglês e Espanhol.

### Consequências
* **Positivas**: Acessibilidade universal para times internacionais de segurança; zero dependência externa de bibliotecas pesadas de tradução; garantia de sincronia entre os tokens de UI e as especificações de conformidade.

---

## 🇺🇸 English

### Context
Triminds Security Layer is deployed across international security operations centers spanning North America, Brazil, and Latin America. Seamless real-time language localization is vital for operational clarity during incident response and compliance reviews.

### Decision
1. **Strict TypeScript Typing**: Defined `SupportedLanguage` and comprehensive `Translations` contracts.
2. **Context Layer**: Built `LanguageContext` with `localStorage` persistence and automatic browser language detection.
3. **Navbar Switcher**: Integrated multi-language switch control directly into the top console header.
4. **Repository Documentation**: Published trilingual versions for `README.md` and all 8 Architectural Decision Records (ADRs).

---

## 🇪🇸 Español

### Contexto y Decisión
Se implementó soporte de internacionalización de primera clase para Portugués, Inglés y Español en la consola de gestión y en la documentación técnica del repositorio, con tipado estricto en TypeScript y cambio de idioma en tiempo real sin recarga.
