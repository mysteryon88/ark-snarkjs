# <h1 align="center"> ark-snarkjs </h1>

Utilities for exporting [arkworks](https://arkworks.rs/) proofs and verifying keys into formats compatible with [snarkjs](https://github.com/iden3/snarkjs) and [garaga](https://github.com/keep-starknet-strange/garaga).
Currently supports **Groth16** on curves **BN254** and **BLS12-381**.

[![dependency status](https://deps.rs/repo/github/mysteryon88/ark-snarkjs/status.svg)](https://deps.rs/repo/github/mysteryon88/ark-snarkjs)

## Installation

```sh
cargo add ark-snarkjs
```

## Upgrading to 0.3.0

`vk_to_snarkjs`, `g1_xy`, `g1_xyz`, `g2_xyxy`, and `g2_xyxy_z` now return `std::io::Result`. Use `?` or handle the error before reading the verification key or coordinates. Infinity points and inconsistent public input counts now produce errors.

## Example

Given an Arkworks proof, verifying key, and public inputs, export them from a function returning `std::io::Result`:

```rust
use ark_bn254::Bn254;
use ark_snarkjs::{export_proof, export_proof_garaga, export_vk};

export_proof::<Bn254, _>(&proof, &public_inputs, "proof.json")?;
export_proof_garaga::<Bn254, _>(&proof, &public_inputs, "garaga_proof.json")?;
export_vk::<Bn254, _>(&vk, public_inputs.len(), "verification_key.json")?;
```

To verify the snarkjs proof, write its public signals to a separate file:

```sh
node -e 'const fs = require("node:fs"); const proof = JSON.parse(fs.readFileSync("proof.json", "utf8")); fs.writeFileSync("public.json", JSON.stringify(proof.publicSignals));'
npx --yes snarkjs groth16 verify verification_key.json public.json proof.json
```

## Supported Curves

- BN254
- BLS12-381

## License

MIT
