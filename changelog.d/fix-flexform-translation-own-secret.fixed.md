- A translation with a state of its own keeps its value when the parent is
  cleared, and a change in a translation does not touch the value of the parent.
  The same holds for a former translation and its former parent
  ([#708](https://github.com/lufox-digital/t3x-nr-vault/issues/708)).
- When a new secret of a FlexForm field cannot be stored, the field goes on
  naming the secret it held before.
