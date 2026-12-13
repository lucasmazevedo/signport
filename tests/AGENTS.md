# tests

Leia ../AGENTS.md quando estiver um nível abaixo da raiz; em qualquer caso siga o AGENTS.md raiz e SPEC.md.

Licença: `AGPL-3.0-or-later`.

Testes de integração e conformidade do núcleo (AGPL-3.0-or-later); fixtures e testes de SDK conforme origem. Somente dados sintéticos, nenhuma chave real. Não confundir teste SoftHSM com hardware ou validação oficial.

`integration/p2_signing.py` (plano P2 D6): Desktop, Hub e Engine reais sobre TLS com chaves sintéticas e SoftHSM. Roda no job `integration` do CI (`.github/workflows/scaffold.yml`), que prepara as dependências; instalar uma CA de teste no store do sistema só em máquina descartável. `integration/p2_hardware.sh` e o modo `campaign` (plano P2 D7) servem o mesmo Hub e Engine a uma estação Windows, para execução manual por uma pessoa; documentos sempre sintéticos. Demais áreas: scaffold.
