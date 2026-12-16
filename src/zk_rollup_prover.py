import hashlib
import json
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sparse_merkle_tree import SparseMerkleTree


class ZKRollupBatchProver:
  """Secuenciador L2 y probador de lotes ZK-Rollup respaldado por un Sparse Merkle Tree."""

  def __init__(self, tree_depth: int = 256):
    self.smt = SparseMerkleTree(depth=tree_depth)
    self.accounts: dict[str, dict] = {}
    self.batch_history: list[dict] = []

  @staticmethod
  def _serialize_account(balance: int, nonce: int) -> bytes:
    payload = json.dumps({"balance": int(balance), "nonce": int(nonce)}, sort_keys=True)
    return payload.encode("utf-8")

  def get_account_state(self, address: str) -> dict:
    return self.accounts.get(address, {"balance": 0, "nonce": 0})

  def execute_and_prove_batch(self, batch_id: int, transactions: list[dict]) -> dict:
    """Valida transacciones L2, actualiza el SMT y genera un testigo ZK + calldata comprimido."""
    old_state_root = self.smt.root
    valid_txs = []
    rejected_txs = 0
    tx_leaves_hashes = []

    for tx in transactions:
      tx_type = tx["type"]
      sender = tx["sender"]
      receiver = tx.get("receiver")
      amount = int(tx["amount"])

      if tx_type == "DEPOSIT":
        st = self.get_account_state(sender)
        new_st = {"balance": st["balance"] + amount, "nonce": st["nonce"]}
        self.accounts[sender] = new_st
        self.smt.update(sender, self._serialize_account(**new_st))
        valid_txs.append(tx)

      elif tx_type == "TRANSFER":
        s_state = self.get_account_state(sender)
        if s_state["balance"] < amount or amount <= 0:
          rejected_txs += 1
          continue
        r_state = self.get_account_state(receiver)

        new_s = {"balance": s_state["balance"] - amount, "nonce": s_state["nonce"] + 1}
        new_r = {"balance": r_state["balance"] + amount, "nonce": r_state["nonce"]}

        self.accounts[sender] = new_s
        self.accounts[receiver] = new_r
        self.smt.update(sender, self._serialize_account(**new_s))
        self.smt.update(receiver, self._serialize_account(**new_r))
        valid_txs.append(tx)

      elif tx_type == "WITHDRAW":
        s_state = self.get_account_state(sender)
        if s_state["balance"] < amount or amount <= 0:
          rejected_txs += 1
          continue
        new_s = {"balance": s_state["balance"] - amount, "nonce": s_state["nonce"] + 1}
        if new_s["balance"] == 0 and new_s["nonce"] == 0:
          self.accounts.pop(sender, None)
          self.smt.update(sender, None)
        else:
          self.accounts[sender] = new_s
          self.smt.update(sender, self._serialize_account(**new_s))
        valid_txs.append(tx)

      tx_digest = hashlib.sha256(json.dumps(tx, sort_keys=True).encode("utf-8")).hexdigest()
      tx_leaves_hashes.append(tx_digest)

    new_state_root = self.smt.root

    # Raíz de compromiso del lote de transacciones
    batch_commitment = hashlib.sha256(
        "".join(tx_leaves_hashes).encode("utf-8")
    ).hexdigest()

    # Testigo criptográfico ZK (simula compromiso público Groth16/PLONK sobre transición de raíz)
    zk_witness_proof = hashlib.sha256(
        f"{old_state_root}|{new_state_root}|{batch_commitment}".encode("utf-8")
    ).hexdigest()

    # Cálculo de compresión de bytes L1 vs. Calldata comprimido ZK-Rollup
    # En L1 estándar una transferencia ERC-20 ocupa ~110 bytes de calldata y ~65,000 gas.
    # En ZK-Rollup (sin firmas ECDSA en L1, usando índices de cuenta de 4 bytes + delta de monto): ~14 bytes/tx.
    n_valid = len(valid_txs)
    uncompressed_l1_bytes = n_valid * 110
    compressed_rollup_bytes = 64 + n_valid * 14  # 64B raíces + 14B por tx comprimida
    compression_ratio = uncompressed_l1_bytes / max(1, compressed_rollup_bytes)

    # Estimación de gas Ethereum L1 (EIP-2028: 16 gas por byte no-cero + ~220k verificación SNARK)
    l1_direct_gas = n_valid * 65000
    l2_batch_l1_gas = 220000 + (compressed_rollup_bytes * 16)
    gas_savings_pct = (1.0 - (l2_batch_l1_gas / max(1, l1_direct_gas))) * 100.0

    record = {
        "batch_id": batch_id,
        "tx_submitted": len(transactions),
        "tx_valid": n_valid,
        "tx_rejected": rejected_txs,
        "old_state_root": old_state_root[:16] + "...",
        "new_state_root": new_state_root[:16] + "...",
        "zk_witness_hash": zk_witness_proof[:16] + "...",
        "active_smt_leaves": len(self.smt.leaves),
        "stored_smt_nodes": len(self.smt.nodes),
        "compression_ratio": round(compression_ratio, 2),
        "l1_gas_per_tx": 65000,
        "rollup_gas_per_tx": round(l2_batch_l1_gas / max(1, n_valid), 1),
        "gas_savings_pct": round(gas_savings_pct, 2),
    }
    self.batch_history.append(record)
    return record


def run_zk_rollup_benchmark():
  rng = np.random.default_rng(42)
  prover = ZKRollupBatchProver(tree_depth=256)

  users = [f"0xUser{i:03d}AbCdEf" for i in range(1, 41)]

  # Lote 1: Depósitos iniciales L1 -> L2 para 40 cuentas
  init_deposits = [
      {"type": "DEPOSIT", "sender": u, "amount": int(rng.integers(2000, 10000))}
      for u in users
  ]
  prover.execute_and_prove_batch(batch_id=1, transactions=init_deposits)

  # Lotes 2 al 10: Escalamiento progresivo de tamaño de lote para medir amortización ZK
  batch_sizes = [12, 20, 35, 50, 75, 100, 130, 165, 200]
  for b_idx, b_size in enumerate(batch_sizes, start=2):
    txs = []
    for _ in range(b_size):
      s, r = rng.choice(users, size=2, replace=False)
      amt = int(rng.integers(15, 250))
      txs.append({"type": "TRANSFER", "sender": str(s), "receiver": str(r), "amount": amt})
    prover.execute_and_prove_batch(batch_id=b_idx, transactions=txs)

  # Auditoría criptográfica de pruebas de inclusión y no-inclusión en el SMT de 256 bits
  current_root = prover.smt.root
  active_addr = users[0]
  empty_addr = "0xUnregisteredZeroAccount999"

  inc_proof = prover.smt.generate_proof(active_addr)
  non_inc_proof = prover.smt.generate_proof(empty_addr)

  inc_valid = SparseMerkleTree.verify_proof(inc_proof, current_root)
  non_inc_valid = SparseMerkleTree.verify_proof(non_inc_proof, current_root)

  df_batches = pd.DataFrame(prover.batch_history)

  print("=== 256-Bit Sparse Merkle Tree & ZK-Rollup Batch Prover Report ===")
  print(f"Final L2 State Root (SHA-256)     : {current_root}")
  print(f"Active Accounts in SMT            : {len(prover.smt.leaves)}")
  print(f"Sparse Nodes Stored vs 2^256      : {len(prover.smt.nodes)} nodes in memory")
  print(f"Inclusion Proof ({active_addr}) : exists={inc_proof['exists']}, verified={inc_valid}")
  print(
      f"Non-Inclusion ({empty_addr})  : exists={non_inc_proof['exists']}, verified={non_inc_valid}"
  )
  print(f"Peak Batch Gas Savings vs L1      : {df_batches['gas_savings_pct'].max():.2f}%\n")
  print(
      df_batches[[
          "batch_id",
          "tx_valid",
          "old_state_root",
          "new_state_root",
          "compression_ratio",
          "rollup_gas_per_tx",
          "gas_savings_pct",
      ]].to_string(index=False)
  )

  # Visualización de 2 paneles: Amortización de Gas ZK-Rollup y Compresión Calldata
  fig, axes = plt.subplots(1, 2, figsize=(15.0, 5.8), dpi=150)

  # Panel 1: Gas amortizado por transacción (L1 Directo vs ZK-Rollup Batch)
  axes[0].plot(
      df_batches["tx_valid"],
      df_batches["l1_gas_per_tx"] / 1000.0,
      color="#dc2626",
      linestyle="--",
      linewidth=2.1,
      label="Ethereum L1 Direct Execution (65.0k Gas/Tx)",
  )
  axes[0].plot(
      df_batches["tx_valid"],
      df_batches["rollup_gas_per_tx"] / 1000.0,
      marker="o",
      color="#2563eb",
      linewidth=2.4,
      label="ZK-Rollup Amortized L1 Gas/Tx (SNARK + Calldata)",
  )
  axes[0].set_xlabel("Transactions per ZK-Rollup Batch")
  axes[0].set_ylabel("L1 Gas Cost per Transaction (Thousands)")
  axes[0].set_title(
      "1. ZK-Rollup Proof Amortization vs. Ethereum L1 Execution",
      fontsize=10.6,
      fontweight="bold",
  )
  axes[0].grid(True, linestyle="--", alpha=0.35)
  axes[0].legend(fontsize=8.5, loc="center right")

  # Panel 2: Factor de compresión de calldata y ahorro porcentual de gas
  ax2 = axes[1].twinx()
  bars = axes[1].bar(
      df_batches["batch_id"].astype(str),
      df_batches["gas_savings_pct"],
      color="#10b981",
      alpha=0.82,
      width=0.58,
      edgecolor="#111827",
      linewidth=0.8,
      label="Net L1 Gas Reduction (%)",
  )
  line2 = ax2.plot(
      df_batches["batch_id"].astype(str),
      df_batches["compression_ratio"],
      color="#7c3aed",
      marker="s",
      linewidth=2.2,
      label="Calldata Compression Ratio (x)",
  )
  axes[1].set_xlabel("Sequential L2 Rollup Batch ID")
  axes[1].set_ylabel("L1 Gas Savings (%)", color="#059669")
  ax2.set_ylabel("Calldata Byte Compression Factor (x)", color="#7c3aed")
  axes[1].set_ylim(0, 108)
  axes[1].set_title(
      "2. L1 Calldata Compression & Cumulative Gas Savings by Batch",
      fontsize=10.6,
      fontweight="bold",
  )
  axes[1].grid(axis="y", linestyle="--", alpha=0.35)

  h1, l1 = axes[1].get_legend_handles_labels()
  h2, l2 = ax2.get_legend_handles_labels()
  axes[1].legend(h1 + h2, l1 + l2, fontsize=8.3, loc="lower right")

  plt.tight_layout()
  plt.savefig("zk_rollup_smt_report.png")
  print("\nZK-Rollup & SMT benchmark report saved as: zk_rollup_smt_report.png")


if __name__ == "__main__":
  run_zk_rollup_benchmark()
