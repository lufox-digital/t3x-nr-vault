- A delete of a vault secret removes only the secret it has read. A secret that
  was created again under the same identifier meanwhile stays, with the local,
  the HashiCorp and the AWS adapter
  ([#671](https://github.com/lufox-digital/t3x-nr-vault/issues/671)).
- When two requests refresh the same OAuth token at the same time and the vault
  refuses the store of one, that store is repeated only while the vault still
  holds the refresh token that was sent
  ([#671](https://github.com/lufox-digital/t3x-nr-vault/issues/671)).
