# Root.ark WebDAV MVP

Este recurso expõe os arquivos do Root.ark em um endpoint WebDAV mínimo para montagem como pasta de rede.

## Como ativar

Defina as variáveis de ambiente antes de iniciar o servidor:

```powershell
$env:WEBDAV_ENABLED="true"
$env:WEBDAV_PATH="/dav"
node server.js
```

Com `npm start`, use as mesmas variáveis antes do comando.

## Variáveis

- `WEBDAV_ENABLED=false`: ativa ou desativa o WebDAV.
- `WEBDAV_PATH=/dav`: caminho público do WebDAV.
- `WEBDAV_ALLOW_DELETE=false`: reservado; DELETE permanece bloqueado no MVP.
- `WEBDAV_ALLOW_MOVE=false`: reservado; MOVE permanece bloqueado no MVP.

## Endpoint

- URL local em desenvolvimento (somente loopback): `http://localhost:3000/dav`
- URL local via proxy TLS: `https://localhost:3000/dav`
- URL pública: `https://seu-dominio/dav`

## Autenticação

O MVP usa Basic Auth com os mesmos usuários e senhas do Root.ark.

Não use token JWT na URL. WebDAV anônimo não é permitido.
Em produção, use HTTPS para proteger usuário e senha durante a conexão.

## Operações suportadas

- `OPTIONS`: informa capacidades WebDAV.
- `PROPFIND`: lista pastas e arquivos acessíveis ao usuário.
- `GET`/`HEAD`: baixa arquivos acessíveis.
- `PUT`: envia arquivo para a pasta alvo como upload pendente de aprovação.
- `MKCOL`: cria uma pasta de nível principal, se o usuário tiver permissão de criar pastas.

## Operações não suportadas no MVP

- `DELETE`: bloqueado por segurança. A deleção WebDAV deve integrar com a Lixeira antes de ser liberada.
- `MOVE`: bloqueado por segurança. Renomear/mover por WebDAV fica para uma etapa posterior.
- `LOCK`/`UNLOCK`: retorna não suportado. O MVP não finge lock para evitar corrupção.
- Arquivos criptografados: não são listados nem baixados via WebDAV neste MVP, porque alguns exigem senha/interação.
- Pastas aninhadas: o Root.ark trabalha com pastas lógicas de primeiro nível; MKCOL aninhado retorna erro.

Em producao, Basic Auth exige HTTPS. Fora de producao, HTTP direto so e aceito em loopback; conexoes via proxy TLS exigem os enderecos exatos em `TRUSTED_PROXIES`.

## Windows

No Explorer, use “Mapear unidade de rede” e informe:

```txt
https://seu-dominio/dav
```

Entre com usuário e senha do Root.ark.

## Linux/macOS

Clientes WebDAV comuns funcionam com Basic Auth, por exemplo `davfs2`, gerenciadores de arquivos GNOME/KDE ou Finder.

## Segurança

- Caminhos são virtuais e normalizados.
- `../`, barras invertidas e caminhos absolutos são rejeitados.
- O servidor nunca expõe caminhos reais do disco.
- Arquivos na Lixeira, expirados, versões internas e arquivos sem permissão não aparecem.
- Uploads via PUT entram como pendentes de aprovação, mantendo o fluxo normal do Root.ark.

## Testes rápidos

```powershell
curl.exe -i -X PROPFIND https://localhost:3000/dav
curl.exe -i -u admin:admin123 -X PROPFIND https://localhost:3000/dav
curl.exe -i -u admin:admin123 -T .\teste.txt https://localhost:3000/dav/teste.txt
curl.exe -i -u admin:admin123 -X MKCOL https://localhost:3000/dav/NovaPastaWebDAV
curl.exe -i -u admin:admin123 -X DELETE https://localhost:3000/dav/teste.txt
```

O `DELETE` deve retornar bloqueado no MVP.

## Bridge WebDAV local da Phase 12

O modulo separado `sync-client/rootark-sync-webdav.js` e um bridge confiavel
somente para o cliente local. Ele escuta em `127.0.0.1` por padrao, exige
`Authorization: Bearer <token>` fornecido pelo chamador e nao e registrado em
uma rota publica do servidor. O bridge aceita `PROPFIND`, `GET`, `HEAD`, `PUT`,
`MKCOL`, `MOVE` e `DELETE`, rejeita traversal, separadores inseguros, symlinks
e destinos fora da raiz, e limita corpos a 8 MiB.

`MOVE` e `DELETE` chamam o journal antes da mutacao. DELETE move o item para
`.rootark-trash` por rename; nao ha delecao permanente. O bridge pode manipular
plaintext somente dentro da raiz autorizada do cliente local. Ele nao deve ser
exposto por proxy, bind publico ou usado como origem plaintext do servidor.
