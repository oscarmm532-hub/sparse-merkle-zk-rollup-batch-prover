# 256-Bit Sparse Merkle Tree & Layer-2 ZK-Rollup Batch Prover

A modular cryptography and Layer-2 blockchain scaling engine built with **Python**, **NumPy**, **Pandas**, and **Matplotlib** that implements a 256-bit **Sparse Merkle Tree (SMT)** with precomputed default subtree hashes, deterministic cryptographic **inclusion and non-inclusion proofs**, and a **ZK-Rollup batch sequencer** benchmarking L1 calldata compression and SNARK verification gas amortization.

## Modular SMT State & ZK-Rollup Proving Architecture
```mermaid
flowchart LR
    A["L2 Transaction Batch<br/>DEPOSIT • TRANSFER • WITHDRAW"] --> B["Sequencer State Transition<br/>Balance & Nonce Validation"]
    B --> C["256-Bit Sparse Merkle Tree<br/>O(depth) Path Hashing & Root Update"]
    C --> D["Cryptographic Proofs<br/>Inclusion & Non-Inclusion Witnesses"]
    C & D --> E["ZK Batch Prover & L1 Calldata<br/>SNARK Amortization & Gas Benchmarks"]
```

## ZK-Rollup Proof Amortization & Calldata Compression Report
<img width="526" height="201" alt="image" src="https://github.com/user-attachments/assets/31daff55-f69e-4a3c-9501-5b4346b03930" />


## Project Structure
* `src/sparse_merkle_tree.py` — Implements a memory-sparse 256-bit Merkle tree storing only active non-default nodes (`O(k log N)` space), computing domain-separated SHA-256 leaf/internal hashes, and generating/verifying 256-sibling inclusion and non-inclusion proofs against any `state_root`.
* `src/zk_rollup_prover.py` — Orchestrates Layer-2 transaction execution (`DEPOSIT`, `TRANSFER`, `WITHDRAW`), transitions the SMT state root across sequential batches, generates batch commitment witnesses, benchmarks Ethereum L1 gas amortization and byte-level calldata compression (`110B` L1 vs. `14B` compressed L2), and exports `zk_rollup_smt_report.png`.
* `requirements.txt` — Project dependencies.

## Key Technical Highlights
* **Memory-Efficient 256-Bit Sparse State:** Precomputes canonical empty subtree digests across all 256 tree levels so zero-balance accounts require zero storage while remaining cryptographically provable.
* **Unified Inclusion & Non-Inclusion Verification:** Proves both active account state membership and non-existence of unregistered addresses using identical 256-step sibling hash reconstruction.
* **Sub-Linear L1 Gas Amortization:** Demonstrates how amortizing a fixed SNARK verification cost (`~220k gas`) plus compressed 14-byte transaction calldata reduces per-transaction Ethereum L1 gas by over 90% as batch sizes scale.

## How to Run Locally
```bash
git clone [https://github.com/oscarmm532-hub/sparse-merkle-zk-rollup-batch-prover.git](https://github.com/oscarmm532-hub/sparse-merkle-zk-rollup-batch-prover.git)
cd sparse-merkle-zk-rollup-batch-prover
pip install -r requirements.txt
python src/zk_rollup_prover.py
```
