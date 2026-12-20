# Trusted Signing Keys

Commit Ed25519 **public** keys (`*.pem`) here.
Never commit private keys.

CI reads this directory from the base ref (`--policy-from <base>`) so pull
requests cannot trust their own keys.
