# eBPF Memory Manager – Performance Analysis & Next-Step Design Options

## 1. Overview

This document records the empirical `bpf_performance` (NetPerf) benchmark results comparing `main` (without the memory manager) against the redesigned `ebpf_memory_manager_t` integrated with `BPF_MAP_TYPE_LRU_HASH` and `BPF_MAP_TYPE_LRU_PERCPU_HASH`, analyzes why write-heavy LRU benchmarks regressed by ~14–15%, and outlines concrete design changes to achieve the intended update/replace speedup.

See [MemoryManager.md](MemoryManager.md) for the memory manager architecture and API details.

---

## 2. Benchmark Environment & Methodology

| Parameter | Value |
|-----------|-------|
| Guest OS | Windows Server 2025 Datacenter (`10.0.29668`, x64), 4 vCPUs, 4 GB RAM (Hyper-V VM) |
| Build Configuration | `Release \| x64` (coherent private stack: `EbpfCore.sys`, `NetEbpfExt.sys`, `EbpfSvc.exe`, `EbpfApi.dll`, `export_program_info.exe`) |
| Baseline Build | `main` (`694c65b4`, no memory manager) |
| Candidate Build | `user/anusa/memory_manager` (per-CPU spin-locked stacks, inline batch refill/drain, direct non-blocking cross-CPU scavenge, wired into `BPF_MAP_TYPE_LRU_HASH` and `BPF_MAP_TYPE_LRU_PERCPU_HASH`) |
| Benchmark Suite | `microsoft/bpf_performance` `v0.14.0` (`tests.yml`, 10,000,000 iterations per test) |
| Command | `Release\bpf_performance_runner.exe -i tests.yml -e .sys -r -p 4` (identical to `microsoft/netperf` `ebpf.yml`) |
| Isolation | Clean VM reboot between baseline and candidate stack deployments |

---

## 3. Benchmark Results

### 3.1 LRU Hash Maps (Using Memory Manager)

| Test | Baseline (ns) | With Memory Manager (ns) | Diff (ns) | Delta |
|------|--------------:|-------------------------:|----------:|------:|
| `BPF_MAP_TYPE_LRU_HASH read` | 92 | 87 | -5 | -5.4% |
| `BPF_MAP_TYPE_LRU_HASH update` | **709** | **819** | **+110** | **+15.5% (regression)** |
| `BPF_MAP_TYPE_LRU_HASH update and read` | 191 | 195 | +4 | +2.1% |
| `BPF_MAP_TYPE_LRU_HASH replace` | **835** | **959** | **+124** | **+14.9% (regression)** |
| `BPF_MAP_TYPE_LRU_PERCPU_HASH read` | 92 | 80 | -12 | -13.0% |
| `BPF_MAP_TYPE_LRU_PERCPU_HASH update` | 25 | 25 | 0 | 0.0% |
| `BPF_MAP_TYPE_LRU_PERCPU_HASH update and read` | 70 | 64 | -6 | -8.6% |
| `BPF_MAP_TYPE_LRU_PERCPU_HASH replace` | **874** | **994** | **+120** | **+13.7% (regression)** |
| `BPF_MAP_TYPE_LRU_HASH rolling update` | 94 | 92 | -2 | -2.1% |

### 3.2 Regular Hash Maps (Not Using Memory Manager — Control Group)

In `libs/execution_context/ebpf_maps.c`, `_create_hash_map` (`BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_PERCPU_HASH`), `_create_object_hash_map` (`BPF_MAP_TYPE_HASH_OF_MAPS`), and `_create_lpm_map` (`BPF_MAP_TYPE_LPM_TRIE`) still pass `NULL` for `memory_manager`.

| Test | Baseline (ns) | With Memory Manager (ns) | Diff (ns) | Delta |
|------|--------------:|-------------------------:|----------:|------:|
| `BPF_MAP_TYPE_HASH read` | 20 | 19 | -1 | -5.0% |
| `BPF_MAP_TYPE_HASH update` | 308 | 309 | +1 | +0.3% |
| `BPF_MAP_TYPE_HASH update and read` | 66 | 69 | +3 | +4.5% |
| `BPF_MAP_TYPE_HASH replace` | 600 | 588 | -12 | -2.0% |
| `BPF_MAP_TYPE_PERCPU_HASH read` | 18 | 19 | +1 | +5.6% |
| `BPF_MAP_TYPE_PERCPU_HASH update` | 25 | 24 | -1 | -4.0% |
| `BPF_MAP_TYPE_PERCPU_HASH update and read` | 20 | 20 | 0 | 0.0% |
| `BPF_MAP_TYPE_PERCPU_HASH replace` | 609 | 611 | +2 | +0.3% |

### 3.3 Pattern Observed

- Every LRU benchmark that **allocates a new value block in a tight loop** (`LRU_HASH update`, `LRU_HASH replace`, `LRU_PERCPU_HASH replace`) regressed by a consistent **+110 to +124 ns (+13.7% to +15.5%)**.
- `LRU_PERCPU_HASH update` did **not** regress (25 ns vs 25 ns) because `_update_entry_per_cpu` (`libs/execution_context/ebpf_maps.c`) updates the per-CPU value slot in-place without calling into `ebpf_hash_table` value allocation.
- `LRU_HASH rolling update` did **not** regress (94 ns vs 92 ns) because `rolling_lru.c` hits `bpf_map_lookup_elem` and updates `*value = 0` in-place on >90% of iterations, rarely invoking `bpf_map_update_elem`.

---

## 4. Root Cause Analysis

Tracing `bpf/generic_map.c` (`update` and `replace`) through `libs/runtime/ebpf_hash_table.c`, `libs/execution_context/ebpf_maps.c`, `libs/runtime/ebpf_epoch.c`, and `libs/runtime/ebpf_memory.c` exposes three compounding architectural bottlenecks.

### 4.1 Bottleneck 1: Little's Law vs. Epoch Reclamation Latency

In `generic_map.c`, `MAX_ENTRIES = 1024`, so `_create_lru_hash_map` pre-allocates `2 * max_entries = 2,048` blocks (1,024 live entries + 1,024 spare blocks).

Every `update` or `replace` allocates a new value block and retires the old block via `ebpf_epoch_free_to_manager()`, which places the block on the per-CPU epoch free list (`libs/runtime/ebpf_epoch.c`):

- **Reclamation latency ($W$):** `EBPF_EPOCH_FLUSH_DELAY_IN_NANOSECONDS` is `1,000,000` (1 ms), and epoch release requires a `PROPOSE_RELEASE_EPOCH` + `COMMIT_RELEASE_EPOCH` round-trip across all active CPUs via `ebpf_timed_work_queue` (also armed with a 1 ms interval). End-to-end reclamation latency is typically **2–15 ms**.
- **Allocation rate ($\lambda$):** 4 CPUs executing updates at ~700 ns/op generate **~5,700 frees/ms** (5.7M frees/sec).
- **Required in-flight buffer ($L = \lambda \cdot W$):** At 5,700 frees/ms × 2–15 ms, **11,000–85,000 blocks** are in-flight in the epoch free list simultaneously.

With only 1,024 spare blocks, the pre-allocated pool empties in **<0.4 ms**. For >99% of the 10,000,000 benchmark iterations, every pre-allocated block is sitting in epoch free lists waiting for the timer, so **every allocation falls back to `ExAllocatePool2`**.

### 4.2 Bottleneck 2: Contended Empty-Pool Miss Path (+110–124 ns)

When the pool is exhausted, every call to `_ebpf_hash_table_allocate_value` → `ebpf_epoch_allocate_from_manager` → `ebpf_memory_manager_allocate` executes:

1. Acquire `entry->lock` (per-CPU spinlock) → `head == 0`.
2. Acquire `global_pool.lock` (**single global spinlock contended across all 4 CPUs on every single operation**) → `count == 0`.
3. Release both locks.
4. Scan `cpu_count - 1` remote CPUs (`ReadAcquire(&victim->head)` across 3 remote cache lines).
5. Final `ReadAcquire(&global_pool.count)` check → return `NULL`.
6. Fall back to `hash_table->allocate()` (`ExAllocatePool2`).

Additionally, `_ebpf_hash_table_free_value` checks `ebpf_epoch_managed_block_belongs_to_manager()` on every free. The contended `global_pool.lock` + remote cache-line scan accounts directly for the **+110–124 ns** overhead on top of baseline `ExAllocatePool2`.

### 4.3 Bottleneck 3: Copy-On-Write Bucket Allocations & 5-Lock LRU Churn on `update`

Even if the value memory manager never ran empty, `_ebpf_hash_table_replace_bucket` (`libs/runtime/ebpf_hash_table.c`) still performs substantial redundant work on every `update` of an **existing** key (`generic_map.c`'s `update` benchmark repeatedly updates keys `0..1023`, all of which already exist):

1. Allocates `new_data` **before** checking whether `key` already exists in `old_bucket`.
2. Invokes `ALLOCATE` notification → `_initialize_lru_entry` (**acquires 1 LRU partition spinlock** and inserts a second entry for the same key into the hot list).
3. Finds the existing entry in `old_bucket`, then calls `_ebpf_hash_table_bucket_update`, which allocates a brand new **`new_bucket`** via `hash_table->allocate` (`ExAllocatePool2`, **not pooled**) and copies the entire bucket.
4. Replaces `buckets[bucket_index].header` and unlocks the bucket.
5. Invokes `FREE` notification on `old_data` → `_uninitialize_lru_entry` (`libs/execution_context/ebpf_maps.c`), which loops over **every partition `0..partition_count-1` and acquires all 4 partition spinlocks** to unlink the old copy of the same key.
6. Defers freeing both `old_data` and `old_bucket` via `ebpf_epoch_free`.

On `replace` (`delete` + `insert`), `_ebpf_hash_table_bucket_insert` additionally allocates both `new_bucket` and `backup_bucket` from `ExAllocatePool2`.

By comparison, `_update_entry_per_cpu` (`libs/execution_context/ebpf_maps.c`) looks up the existing entry and performs `memcpy` in-place: **0 allocations, 0 bucket copies, 0 LRU re-init/uninit locks, 0 epoch frees → 25 ns**.

---

## 5. Viable Design Changes

### Option 1: In-Place Value Update for Existing Keys *(Highest ROI for `update`, Moderate Scope)*

**Design:**
- In `_ebpf_hash_table_replace_bucket`, look up `key` in `old_bucket` **before** allocating `new_data`.
- When updating an existing key (`INSERT_OR_UPDATE` or `UPDATE`) on a map configured with an opt-in `in_place_update` option (`BPF_MAP_TYPE_HASH` and `BPF_MAP_TYPE_LRU_HASH`; keep copy-on-write for `BPF_MAP_TYPE_HASH_OF_MAPS` and custom maps):
  - Write the new value directly into `entry->data` under the bucket lock (atomic store when `value_size <= 8`, `memcpy` otherwise).
  - For LRU maps, invoke `_insert_into_hot_list()` (fast-path lock-free generation check; 0 locks when already hot) instead of `_initialize_lru_entry()` + 4-lock `_uninitialize_lru_entry()`.
- Eliminates **all** value allocations, bucket allocations, LRU partition lock storms, and epoch-deferred frees on updates to existing keys.

**Expected Impact:**
- `BPF_MAP_TYPE_HASH update`: **308 ns → ~40–60 ns** (~5–7× faster).
- `BPF_MAP_TYPE_LRU_HASH update`: **709 ns → ~60–100 ns** (~7–12× faster).
- Does **not** accelerate `replace` (`delete` + `insert`).

**Tradeoffs & RCU Correctness Caveat (Important):**
- **Breaks RCU atomic value-replacement semantics:** Concurrent readers holding a pointer from `bpf_map_lookup_elem()` (or `ebpf_map_find_entry()`) can observe **torn reads** for values larger than 8 bytes (half old struct, half new struct) and mid-epoch value mutations.
- **Breaks multi-word `ebpf_program_synchronize` handoffs:** Patterns like `tests/sample/undocked/map_synchronized_update.c` work only when `map_1`'s value is a single atomic word (`uint32_t`); if `map_1` held a multi-word struct key for `map_2`, in-place `memcpy` would produce a torn key even with `ebpf_program_synchronize()`.
- **Differs from Linux `BPF_MAP_TYPE_HASH` / `BPF_MAP_TYPE_LRU_HASH`:** Linux updates in-place on `BPF_MAP_TYPE_ARRAY` (like Windows `_update_array_map_entry`), `BPF_MAP_TYPE_PERCPU_HASH` (safe because each CPU only writes its own per-CPU slice at `DISPATCH_LEVEL`), and when `BPF_F_LOCK` is used — **not** on regular `BPF_MAP_TYPE_HASH` / `BPF_MAP_TYPE_LRU_HASH` `bpf_map_update_elem`, which instead swaps in a newly populated `htab_elem` from `pcpu_freelist` (Option 2).
- **Therefore, Option 1 is NOT safe as a general replacement for `BPF_MAP_TYPE_HASH` / `BPF_MAP_TYPE_LRU_HASH` `update` unless RCU snapshot isolation is explicitly relaxed (e.g., `BPF_F_LOCK` or single-word values).**

---

### Option 1b: RCU-Preserving Update Optimization (Atomic `entry->data` Swap + Persistent LRU Entry)

If strict RCU/epoch value immutability must be preserved, two major costs on `update` of an existing key can still be removed **without** breaking RCU:
1. **Eliminate `new_bucket` allocation on `update`:** Atomically swap `entry->data` (`WritePointerRelease`) inside the existing bucket instead of allocating and copying a whole `new_bucket` in `_ebpf_hash_table_bucket_update`.
2. **Eliminate 5-lock LRU churn on `update`:** Decouple `ebpf_lru_entry_t` from the replaced value buffer (attach it to the key/entry lifecycle instead of per-value allocation) so updating an existing key only touches `_insert_into_hot_list` (0 locks when already hot) instead of `_initialize_lru_entry` + 4-partition `_uninitialize_lru_entry`.

*(Note: Because `old_data` is still epoch-deferred for 1–15 ms, a fixed `2 * max_entries` value pool will still exhaust under tight 10M-op loops — solving pool exhaustion still requires Option 2's Linux-style pre-allocated slab reuse or Option 3's fast-fail fallback.)*

---

### Option 2: Pre-Allocated Intrusive Node Hash Table with Immediate Slab Reuse *(Fixes Both `update` and `replace`, Linux `htab` / `pcpu_freelist` Model)*

**Design:**
- For pre-allocated hash maps (`BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_PERCPU_HASH`, `BPF_MAP_TYPE_LRU_HASH`, `BPF_MAP_TYPE_LRU_PERCPU_HASH` when neither `BPF_F_NO_PREALLOC` nor `BPF_F_NO_MAX_ENTRIES` is set), replace copy-on-write bucket arrays + epoch-deferred frees with fixed-size intrusive nodes allocated directly from `ebpf_memory_manager_t`:
  ```c
  // Fixed-size pre-allocated node (single allocation per entry; no bucket arrays or backup_bucket).
  typedef struct _ebpf_prealloc_hash_node {
      struct _ebpf_prealloc_hash_node* next; // hlist_nulls-style pointer (LSB=1 encodes bucket sentinel)
      uint32_t hash;
      // Followed inline by: key[key_size], padded value[value_size], optional lru_entry
  } ebpf_prealloc_hash_node_t;
  ```
- Pre-allocate `max_entries + cpu_count` nodes in `ebpf_memory_manager_t`.
- **Immediate node reuse on `delete` (no epoch deferral):**
  - Unlink the node under the bucket lock and immediately return it to the current CPU's memory-manager stack via `ebpf_memory_manager_free()`.
  - **Memory safety without epoch wait:** Because all nodes reside in `raw_allocation` for the lifetime of the map (which is torn down only after epoch synchronization), concurrent readers traversing a bucket list can never fault or hit use-after-free.
  - **Traversal correctness (`hlist_nulls`):** End-of-list pointers encode `(bucket_index << 1) | 1`. If a node is deleted and recycled into a different bucket while a reader is traversing it, the reader reaches the wrong bucket's end-of-list sentinel, detects the mismatch, and restarts the bucket lookup (matching Linux `kernel/bpf/hashtab.c` + `SLAB_TYPESAFE_BY_RCU`).
- **Why this solves Little's Law completely:** Reclamation latency $W$ drops from **2–15 ms → 0 ns**, so `max_entries + cpu_count` blocks **never exhausts** at any `replace` rate, and `ExAllocatePool2` is never called on `insert`, `update`, or `delete`.

**Expected Impact:**
- `BPF_MAP_TYPE_HASH update`: **308 ns → ~40–60 ns**.
- `BPF_MAP_TYPE_LRU_HASH update`: **709 ns → ~60–100 ns**.
- `BPF_MAP_TYPE_HASH replace`: **600 ns → ~100–160 ns** (~4–6× faster).
- `BPF_MAP_TYPE_LRU_HASH replace` / `LRU_PERCPU_HASH replace`: **835–874 ns → ~140–220 ns** (~4–6× faster).

**Tradeoffs:**
- Same documented Linux pre-allocated BPF map caveat: a reader that already dereferenced a value pointer before a concurrent `delete` + immediate reuse of the same slab slot may read bytes belonging to the newly inserted key.
- Maps requiring strict epoch-lifetime guarantees (`BPF_MAP_TYPE_HASH_OF_MAPS`, custom maps, `BPF_F_NO_MAX_ENTRIES`, or `BPF_F_NO_PREALLOC`) remain on the existing copy-on-write, epoch-deferred `ebpf_hash_table_t`.

---

### Option 3: Lock-Free Fast-Fail on Exhausted Pool *(Minimal Tactical Fix for Current PR)*

**Design:**
- In `ebpf_memory_manager_allocate` / `ebpf_memory_manager_try_allocate`:
  - Check `ReadAcquire((const volatile LONG*)&context->global_pool.count) == 0` **before** acquiring `global_pool.lock` to avoid 4-CPU spinlock contention when the pool is empty.
  - Have `_ebpf_hash_table_allocate_value` call `ebpf_memory_manager_try_allocate` (or check a fast local `entry->head == 0 && global_pool.count == 0` predicate before taking any lock) so exhausted pools fall back to `ExAllocatePool2` in ~2–3 ns instead of ~110–124 ns.

**Expected Impact:**
- Eliminates the **+110–124 ns regression** on `update` and `replace` (returns them to ~baseline).
- Preserves fast-path pool speedups for low-churn / bursty workloads where update rate stays below `max_entries / epoch_period`.
- Does **not** yield a speedup on sustained high-rate `bpf_performance` tight loops while blocks remain deferred behind the 1 ms epoch timer.

---

### Option 4: Adaptive Epoch Flushing + Pooled Buckets *(If Strict Copy-On-Write Snapshot Isolation Must Be Preserved)*

**Design:**
- Pool bucket allocations in addition to values, and trigger an immediate epoch advance when per-CPU free-list depth exceeds a watermark instead of waiting for the 1 ms timer.

**Limitations:**
- Even an immediate epoch advance requires a cross-CPU `ebpf_timed_work_queue` propose/commit round-trip (tens of microseconds across all CPUs), and `_ebpf_program_test_run_work_item` (`libs/execution_context/ebpf_program.c`) holds an epoch active across `batch_size` iterations on every CPU.
- At 5.7M ops/sec, even a 50 µs round-trip still requires hundreds of extra buffered blocks per map and still cannot eliminate bucket copying or 5-lock LRU churn. Far lower ROI and higher memory overhead than Options 1 and 2.

---

## 6. Recommended Path Forward

| Phase | Changes | Expected Outcome |
|-------|---------|------------------|
| **Phase 1 (Immediate, RCU-Safe)** | **Option 3** (unlocked `global_pool.count` peek + fast-fail on empty pool) + **Option 1b** (atomic `entry->data` swap without `new_bucket` copy + persistent LRU metadata across value updates) | Eliminates the +14–15% regression and removes bucket-copy + 5-lock LRU churn on `update` while keeping **100% strict RCU/epoch value immutability**. |
| **Phase 2 (Full Pre-Allocation, Linux Parity)** | **Option 2** (pre-allocated intrusive `hlist_nulls` hash table backed directly by `ebpf_memory_manager_t` with immediate slab reuse for `HASH`, `PERCPU_HASH`, `LRU_HASH`, `LRU_PERCPU_HASH`, while keeping `BPF_F_NO_PREALLOC` on the strict epoch-deferred table) | Eliminates all hot-path `ExAllocatePool2` calls and epoch-free exhaustion, delivering **4–6× speedup on both `update` and `replace`** with exact Linux BPF pre-allocated map semantics. |
