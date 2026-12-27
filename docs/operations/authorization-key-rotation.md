<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Rotação e revogação da chave de autorização do Hub

Procedimento do operador para a chave que assina seleções e autorizações. Ensaiado com dados sintéticos em `apps/hub/tests/Integration/SelectionRevocationTest.php` (lado Hub); o passo no Desktop usa o comando `trust`, coberto pelos testes de provisionamento. Não há ensaio registrado em uma instalação real.

## Rotação programada

1. `php artisan signport:keys:generate` cria a chave pendente; anote o `kid`.
2. Obtenha o thumbprint da chave nova no JWKS (`GET /.well-known/jwks.json`) e, em cada computador que confia na instalação, execute `SignPort.NativeHost.exe trust add-key --instance-id <uuid> --key <kid>=<thumbprint>`. Confira o thumbprint por um canal que não seja a própria página.
3. Somente depois, `php artisan signport:keys:rotate <kid>`. A chave anterior passa a `verify_only` por 360 s: o que já foi emitido continua válido nessa janela e nada novo é emitido com ela.
4. Passada a janela, `php artisan signport:keys:retire`.
5. No Desktop, remova o pin antigo: `trust remove-key --instance-id <uuid> --key <kid antigo>`.

Inverter os passos 2 e 3 não libera nada indevido, mas o Desktop recusa as autorizações novas até receber o pin.

## Revogação (suspeita de comprometimento)

1. `php artisan signport:keys:revoke <kid> --reason=compromise`. Irreversível. Retira seleções aceitas sob a chave, cancela tentativas ainda não consumidas e passa a recusar o consumo.
2. Se não houver outra chave ativa: `keys:generate`, `keys:activate <kid>` e o `trust add-key` acima.
3. Em cada computador, `trust remove-key` do pin revogado. A remoção local não informa o Hub e a revogação no Hub não altera o computador: os dois passos são necessários.
4. Quem assina seleciona o certificado de novo.

Depois de qualquer comando interrompido, `php artisan signport:keys:reconcile`.

## Limites

Uma assinatura já consumida e liberada antes da revogação não é desfeita. Não há revogação por instância de Desktop: ver o plano correspondente.
