- When the audit entry of a form edit of a secret cannot be written, the
  rollback takes back only what that edit changed. A group or a column that
  another edit has changed since keeps the later state, and the message to the
  editor names it
  ([#721](https://github.com/lufox-digital/t3x-nr-vault/issues/721)).
