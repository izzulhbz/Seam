### Demo keys

These ECDSA P-256 key pairs are **throwaway demo keys, published on purpose**. They were generated only for the assignment demo and are not used anywhere real. Anyone can read the private keys here, so never use them to sign anything that matters.

| File | Use |
|---|---|
| `private_keys/private_key_ecdsa_alice.pem` | Sign when protecting a file as Alice |
| `public_keys/public_key_ecdsa_alice.pem` | Verify a file Alice protected |
| `private_keys/private_key_ecdsa_bob.pem` | Sign when protecting a file as Bob |
| `public_keys/public_key_ecdsa_bob.pem` | Verify a file Bob protected |

Upload a private key on a **Protect** tab and the matching public key on a **Verify** tab.

The rest of the repo still ignores `.pem`, `.key` and `.p12` files, so real keys can't be committed by accident. Only this folder is excepted.
