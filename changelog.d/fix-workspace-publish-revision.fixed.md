- A publish of a staged change of a vault secret applies it only to the live
  secret it compared at its start. When another request changes the live secret
  while the publish runs, the newer secret and the staged copy both stay, and an
  error message names the field
  ([#681](https://github.com/lufox-digital/t3x-nr-vault/issues/681)).
