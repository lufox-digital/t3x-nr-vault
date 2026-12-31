- A record that shares its vault secret with a record it is no translation of,
  such as a former translation and its former parent, gets a secret of its own
  for a new value and an empty field for a clear. The other record keeps the
  secret ([#708](https://github.com/lufox-digital/t3x-nr-vault/issues/708)).
- A clear of a vault field also empties the field of the translations that still
  hold the deleted secret. A message tells the editor how many there were
  ([#708](https://github.com/lufox-digital/t3x-nr-vault/issues/708)).
- When a record and a translation that shares its secret are published together
  with the same new value, no message says that a change was dropped
  ([#708](https://github.com/lufox-digital/t3x-nr-vault/issues/708)).
