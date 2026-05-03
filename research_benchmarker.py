import time
import pandas as pd
from hybrid_engine import HybridPQCManager
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

def run_research_suite():
    results = []
    # Test Parameters
    algs = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    file_sizes_kb = [1, 100, 1000, 5000] # 1KB to 5MB
    network_scenarios = {"Low_Latency": 0, "High_Latency_5G": 40} # in ms

    print("[*] Starting Research Benchmarking...")

    for scenario, delay in network_scenarios.items():
        for alg_name in algs:
            manager = HybridPQCManager(alg_name)
            
            for size in file_sizes_kb:
                # Prepare Dummy Data
                data = b"X" * (size * 1024)
                
                # SIMULATE SERVER KEYS (Normally fetched via API)
                s_priv_ecc = x25519.X25519PrivateKey.generate()
                s_pub_ecc_bytes = s_priv_ecc.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
                s_pub_pqc = manager.generate_server_pqc_keypair()

                # --- START TIMER ---
                start_time = time.perf_counter()
                
                # Simulate Network Jitter
                time.sleep(delay / 1000)
                
                # Execute Hybrid Handshake & Encryption
                key, c_pub_ecc, pqc_ct = manager.generate_client_handshake(s_pub_ecc_bytes, s_pub_pqc)
                encrypted_blob = manager.encrypt_payload(key, data)
                
                end_time = time.perf_counter()
                total_ms = (end_time - start_time) * 1000

                # Log results for the paper
                results.append({
                    "Scenario": scenario,
                    "Algorithm": alg_name,
                    "FileSize_KB": size,
                    "Execution_Time_ms": round(total_ms, 2),
                    "PQC_Overhead_Bytes": len(pqc_ct)
                })
                print(f"Done: {alg_name} | {size}KB | {scenario}")

    # Save to CSV for plotting
    df = pd.DataFrame(results)
    df.to_csv("pqc_cloud_results.csv", index=False)
    print("\n[✔] Research Suite Complete. Data saved to 'pqc_cloud_results.csv'.")

if __name__ == "__main__":
    run_research_suite()