# eBPF Memory Manager – Architecture & Design

> **Performance evaluation & follow-up design analysis:** See [MemoryManagerPerfAnalysis.md](MemoryManagerPerfAnalysis.md) for NetPerf VM benchmark results (`main` vs. memory manager), root-cause analysis of epoch-deferral pool exhaustion under sustained update/replace loops, and next-step design options.

## 1. Motivation

Today, `ebpf_epoch_allocate()` / `ebpf_epoch_free()` delegate directly to `cxplat_allocate()` (i.e., `ExAllocatePool2`) for every allocation and prepend an `ebpf_epoch_allocation_header_t` for deferred reclamation. This works correctly but incurs pool allocator overhead on every call, which is significant for hot paths like hash-table insert/delete where the value size is known and fixed.

The memory manager introduces a **pre-allocated, per-CPU block pool** that eliminates pool allocator calls on the fast path while remaining transparent to existing callers of `ebpf_epoch_allocate` / `ebpf_epoch_free`.

### Goals

| # | Goal |
|---|------|
| G1 | Zero pool-allocator calls on the fast-path alloc/free. |
| G2 | Uncontended per-CPU fast path safe at both `PASSIVE_LEVEL` and `DISPATCH_LEVEL`. |
| G3 | Transparent integration with the existing epoch reclamation system. |
| G4 | Automatic load balancing via inline batch refill/drain and direct cross-CPU scavenging (no background rebalance threads or affinity hopping). |
| G5 | Clean separation: new module in `ebpf_memory.c` / `ebpf_memory.h`. |

### Non-Goals

- General-purpose variable-size allocator.  Each memory manager instance handles a single fixed block size.
- NUMA-aware placement (future enhancement).

---

## 2. Public API

```c
// Opaque handle returned by initialize.
typedef struct _ebpf_memory_manager ebpf_memory_manager_t;

// 1. Initialize – allocates N blocks of size S.
_Must_inspect_result_ ebpf_result_t
ebpf_memory_manager_initialize(
    _Out_ ebpf_memory_manager_t** context,
    uint32_t block_count,   // N – total number of pre-allocated blocks
    size_t   block_size);   // S – usable size of each block (bytes)

// 2. Allocate – returns one block from the pool.
//    Safe at PASSIVE_LEVEL or DISPATCH_LEVEL. Checks local per-CPU stack,
//    then batch-refills from the global pool, and finally performs a
//    non-blocking direct cross-CPU scavenge before returning NULL.
//    Returned blocks are 16-byte aligned (8-byte on 32-bit) and are NOT zero-initialized.
_Must_inspect_result_ _Ret_maybenull_ void*
ebpf_memory_manager_allocate(_Inout_ ebpf_memory_manager_t* context);

// 2b. Try Allocate – local + global only variant.
//     Checks per-CPU stack and global pool (with batch refill), skipping
//     cross-CPU scavenging. Returns NULL immediately if both are empty.
_Must_inspect_result_ _Ret_maybenull_ void*
ebpf_memory_manager_try_allocate(_Inout_ ebpf_memory_manager_t* context);

// 3. Free – returns one block to the pool.
void
ebpf_memory_manager_free(
    _Inout_ ebpf_memory_manager_t* context,
    _Frees_ptr_ void* block);

// 4. Uninitialize – tears down the pool.
void
ebpf_memory_manager_uninitialize(_Frees_ptr_ ebpf_memory_manager_t* context);

// 5. Ownership check – returns true if the block is a valid aligned block
//    belonging to this manager's pool.
bool
ebpf_memory_manager_owns_block(
    _In_ const ebpf_memory_manager_t* context,
    _In_ const void* block);
```

All functions follow existing eBPF naming conventions (`lower_snake_case`, `ebpf_` prefix, SAL annotations, `ebpf_result_t` return).

### 2.1 `allocate` vs `try_allocate`

Both `ebpf_memory_manager_allocate` and `ebpf_memory_manager_try_allocate` are non-blocking
and safe to call at `DISPATCH_LEVEL`.

- `ebpf_memory_manager_allocate` checks the local per-CPU stack, batch-refills from the
  global pool, and if both are empty performs a direct cross-CPU scavenge (using unlocked
  acquire-read peeks to skip empty CPUs without touching their locks). When a victim CPU
  has blocks, it takes one block and spills half of the victim's remaining blocks into the
  global pool so subsequent allocations hit the global batch-refill path.
- `ebpf_memory_manager_try_allocate` performs only the local per-CPU check and global pool
  batch refill, never acquiring remote CPU spin locks.

*Design evolution note:* An earlier prototype used a lock-free per-CPU stack coupled with a
`PASSIVE_LEVEL` background work item that hopped thread affinity across all CPUs and a
busy-spinning `_ebpf_memory_synchronous_rebalance`. That design had fatal concurrency issues:
(1) spin-waiting for a `PASSIVE_LEVEL` worker at `DISPATCH_LEVEL` deadlocks; (2) pinned
`REALTIME_PRIORITY_CLASS` threads spinning on `YieldProcessor()` starved the affinity-hopping
worker under stress; and (3) `uninitialize()` spinning on `rebalance_pending` could deadlock
on usersim's single-threaded `cxplat` work-item pool during deferred map teardown. Replacing
the background rebalance thread with per-CPU spin locks, inline batch refill/drain, and direct
cross-CPU scavenging eliminates all of these failure modes while keeping the fast path
completely uncontended.

---

## 3. Internal Data Structures

### 3.1 Top-Level Context

```
┌─────────────────────────────────────────────────┐
│              ebpf_memory_manager_t              │
│                                                 │
│  block_size          : size_t                   │
│  block_stride        : size_t  (16-byte aligned)│
│  total_block_count   : uint32_t       (= N)     │
│  cpu_count           : uint32_t                 │
│  raw_allocation      : void*  ─── single        │
│  │                              contiguous      │
│  │                              allocation for  │
│  │                              all N blocks    │
│  per_cpu_entries     : ─────► [per_cpu_entry[0]]│
│                               [per_cpu_entry[1]]│
│                               [       ...      ]│
│                               [per_cpu_entry[P]]│
│  global_pool         : ─────► global_pool_t     │
│  global_only         : bool                     │
│     // true if N < EBPF_MEMORY_MIN_BLOCKS_PER_CPU│
│     // * cpu_count. All blocks in global pool,  │
│     // no per-CPU entries.                      │
└─────────────────────────────────────────────────┘
```

**Global-only mode:** When the total block count is too small to meaningfully distribute
across CPUs (fewer than `EBPF_MEMORY_MIN_BLOCKS_PER_CPU` (8) blocks per CPU), the manager
uses a single global spin-locked pool with no per-CPU arrays.

### 3.2 Per-CPU Entry (cache-line aligned, uncontended spin lock)

```c
__declspec(align(EBPF_CACHE_LINE_SIZE))
typedef struct _ebpf_memory_per_cpu_entry
{
    KSPIN_LOCK lock;       // Uncontended on fast path; enables safe cross-CPU scavenge.
    void**     slots;      // Array of pointers to free blocks.
    uint32_t   capacity;   // Total slots in this array (~2x initial per-CPU share).
    uint32_t   head;       // Number of available blocks in this stack (0..capacity).
} ebpf_memory_per_cpu_entry_t;
```

The per-CPU array operates as a **LIFO stack** (push/pop at `head`):

- **Allocate:** `block = slots[--head]`
- **Free:** `slots[head++] = block`

Each per-CPU entry has its own cache-line-aligned `KSPIN_LOCK`. On the fast path, only the
owning CPU accesses its entry, so the lock is L1-hot and uncontended. Having a per-CPU lock
allows another CPU to safely scavenge blocks directly at `DISPATCH_LEVEL` when both its local
stack and the global pool are empty, without DPCs, work items, or thread-affinity migration.

**Lock ordering invariant:** Whenever both a per-CPU lock and `global_pool.lock` are held,
the per-CPU lock is ALWAYS acquired first. No code path ever holds two per-CPU locks
simultaneously. This strict partial order guarantees deadlock freedom.

### 3.3 Global Pool (protected by a spin lock)

```c
typedef struct _ebpf_memory_global_pool
{
    void**         slots;       // Array of pointers to free blocks.
    uint32_t       capacity;    // = N (100% to handle worst case).
    uint32_t       count;       // Number of blocks currently in the global pool.
    KSPIN_LOCK     lock;        // Protects slots[] and count.
} ebpf_memory_global_pool_t;
```

The global pool is the **overflow / underflow reservoir**.  It is accessed:
- During initialization (no contention).
- On the slow path when a per-CPU list is empty or full.
- During asynchronous load-balancing.

A spin lock is acceptable here because the critical section is O(1) for single-block operations and O(K) for batch transfers during rebalancing (K is small, ~tens of blocks).

---

## 4. Algorithms

### 4.1 Initialize (`ebpf_memory_manager_initialize`)

```
Input:  N (block_count), S (block_size)
Output: context C

1.  Compute aligned stride:
       block_stride = align_up(S, sizeof(void*) * 2)   // 16-byte aligned on 64-bit
    Validate N * block_stride and N * sizeof(void*) with overflow-checked arithmetic.

2.  cpu_count = ebpf_get_cpu_count();
    global_only = (N < cpu_count * EBPF_MEMORY_MIN_BLOCKS_PER_CPU);

3.  Allocate context C, contiguous raw_allocation (N * block_stride), and
    global_pool.slots (capacity = N). Each block_i starts at raw + i * block_stride.

4.  If global_only: populate global_pool with all N blocks and return C.

5.  Otherwise (per-CPU mode):
        a. global_blocks  = floor(0.20 * N)
           per_cpu_blocks = N - global_blocks
           blocks_per_cpu = per_cpu_blocks / cpu_count
           remainder      = per_cpu_blocks % cpu_count
           max_initial    = blocks_per_cpu + (remainder > 0 ? 1 : 0)
        b. per_cpu_capacity = min(N, max(2, max_initial * 2))
           // 2x initial fill means each CPU starts at ~50% capacity (the equilibrium
           // target), providing hysteresis for both bursts of frees and bursts of allocs.
        c. Initialize each per-CPU KSPIN_LOCK and allocate slots[per_cpu_capacity].
        d. Distribute 80% of blocks across per-CPU stacks and remaining 20% to global_pool.

6.  Return C.
```

**Capacity sizing rationale:**
- Global pool capacity = N (100%) so it can absorb all blocks in the worst case.
- Per-CPU capacity = `~2x` initial per-CPU share (`~50%` initial fill) so batch refill (from empty to 50%) and batch drain (from 100% to 50%) have full hysteresis and never thrash `global_pool.lock`.

### 4.2 Allocate (`ebpf_memory_manager_allocate` / `ebpf_memory_manager_try_allocate`)

```
1.  old_irql = ebpf_raise_irql_to_dispatch_if_needed()
2.  cpu_id   = ebpf_get_current_cpu()
3.  entry    = &context->per_cpu_entries[cpu_id]

4.  // ── Tier 1: Fast Path (uncontended per-CPU lock) ──
    KeAcquireSpinLockAtDpcLevel(&entry->lock)
    IF entry->head > 0:
        block = entry->slots[--entry->head]
        KeReleaseSpinLockFromDpcLevel(&entry->lock)
        ebpf_lower_irql_from_dispatch_if_needed(old_irql)
        return block

5.  // ── Tier 2: Slow Path 1 – Batch refill from global pool ──
    // Lock order: entry->lock -> global_pool.lock
    KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock)
    IF context->global_pool.count > 0:
        block = context->global_pool.slots[--context->global_pool.count]
        refill = min(entry->capacity / 2, context->global_pool.count)
        FOR j in [0, refill):
            entry->slots[entry->head++] = context->global_pool.slots[--context->global_pool.count]
        KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock)
        KeReleaseSpinLockFromDpcLevel(&entry->lock)
        ebpf_lower_irql_from_dispatch_if_needed(old_irql)
        return block
    KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock)
    KeReleaseSpinLockFromDpcLevel(&entry->lock)

    IF try_allocate (allow_scavenge == false):
        ebpf_lower_irql_from_dispatch_if_needed(old_irql)
        return NULL

6.  // ── Tier 3: Slow Path 2 – Direct non-blocking cross-CPU scavenge ──
    // entry->lock is released before acquiring any victim->lock (at most one per-CPU lock held).
    FOR offset in [1, cpu_count):
        victim = &context->per_cpu_entries[(cpu_id + offset) % cpu_count]
        IF ReadAcquire(&victim->head) == 0:
            continue                                 // Skip empty CPUs without locking
        KeAcquireSpinLockAtDpcLevel(&victim->lock)
        IF victim->head > 0:
            block = victim->slots[--victim->head]
            // Spill half of victim's remaining blocks to global_pool so subsequent
            // allocations hit Tier 2 batch-refill instead of scanning CPUs again.
            spill = victim->head / 2
            IF spill > 0:
                KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock)
                Move 'spill' blocks from victim->slots to global_pool.slots
                KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock)
            KeReleaseSpinLockFromDpcLevel(&victim->lock)
            ebpf_lower_irql_from_dispatch_if_needed(old_irql)
            return block
        KeReleaseSpinLockFromDpcLevel(&victim->lock)

7.  // Final check of global_pool (in case another CPU spilled during our scan).
    IF ReadAcquire(&context->global_pool.count) > 0:
        KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock)
        IF context->global_pool.count > 0:
            block = context->global_pool.slots[--context->global_pool.count]
        KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock)

    ebpf_lower_irql_from_dispatch_if_needed(old_irql)
    return block   // NULL if all N blocks are genuinely in use
```

### 4.3 Free (`ebpf_memory_manager_free`)

```
1.  Validate block != NULL and ebpf_memory_manager_owns_block(context, block)
    (asserts in Debug; safely returns without corrupting pool in Release).

2.  old_irql = ebpf_raise_irql_to_dispatch_if_needed()
3.  cpu_id   = ebpf_get_current_cpu()
4.  entry    = &context->per_cpu_entries[cpu_id]

5.  // ── Fast Path ──
    KeAcquireSpinLockAtDpcLevel(&entry->lock)
    IF entry->head < entry->capacity:
        entry->slots[entry->head++] = block
        KeReleaseSpinLockFromDpcLevel(&entry->lock)
        ebpf_lower_irql_from_dispatch_if_needed(old_irql)
        return

6.  // ── Slow Path: per-CPU stack full – batch-drain half to global pool ──
    // Lock order: entry->lock -> global_pool.lock
    drain_count = entry->head - (entry->capacity / 2)
    KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock)
    Push 'block' and 'drain_count' blocks from entry->slots to global_pool.slots
    (guarded by count < capacity)
    KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock)
    KeReleaseSpinLockFromDpcLevel(&entry->lock)
    ebpf_lower_irql_from_dispatch_if_needed(old_irql)
```

### 4.4 Uninitialize (`ebpf_memory_manager_uninitialize`)

```
1.  total_returned = global_pool.count
    For each CPU i (if not global_only):
        total_returned += per_cpu_entries[i].head
    ASSERT(total_returned == total_block_count)  // All blocks returned.

2.  Free per_cpu_entries[i].slots for each CPU, then per_cpu_entries.
3.  Free global_pool.slots.
4.  Free raw_allocation (single free for all blocks).
5.  Free the context C.
```

Because there is no background rebalance work item, `uninitialize` never spins or waits
on worker threads and cannot deadlock when invoked from an epoch work item callback.

---

## 5. Load Balancing

### 5.1 Implemented Approach: Inline Batch Refill/Drain + Direct Cross-CPU Scavenge

Rather than scheduling a separate `PASSIVE_LEVEL` background work item to hop thread affinity
across CPUs, load balancing is performed **inline at `DISPATCH_LEVEL`** in O(batch) time:

1. **Batch refill on empty (`allocate` / `try_allocate` Tier 2):** When a CPU's stack hits 0,
   it pulls `min(capacity / 2, global_pool.count)` blocks from `global_pool` in a single lock
   acquisition, restoring the CPU toward 50% fill.
2. **Batch drain on full (`free` slow path):** When a CPU's stack hits `capacity`, it pushes
   half its stack (`capacity - capacity / 2` blocks) plus the freed block to `global_pool` in
   a single lock acquisition, returning the CPU to 50% fill.
3. **Direct cross-CPU scavenge on exhaustion (`allocate` Tier 3):** When both the local stack
   and `global_pool` are empty, `allocate` peeks at remote CPUs' `head` via `ReadAcquire`
   (zero lock traffic on empty CPUs), steals one block from the first non-empty CPU, and
   spills half of that CPU's remaining blocks into `global_pool` so subsequent allocations
   refill in batches from `global_pool`.

### 5.2 Earlier Proposals Evaluated (Historical Context)

Earlier design iterations evaluated three asynchronous rebalancing proposals using a
`PASSIVE_LEVEL` work item (Proposal A: fair-share redistribution, Proposal B: 25%/50%/75%
watermark-based rebalancing, Proposal C: DPC work-stealing). Proposal B was initially
prototyped, but testing revealed fundamental concurrency problems with background
affinity-hopping rebalance threads:
- Calling `allocate` at `DISPATCH_LEVEL` deadlocked when waiting for a `PASSIVE_LEVEL` worker.
- Under exhaustion stress with pinned `REALTIME_PRIORITY_CLASS` threads, spinning in
  `YieldProcessor()` starved the affinity-hopping worker across all CPUs.
- Calling `uninitialize` from a deferred epoch work item deadlocked on usersim's 1-thread
  `cxplat` work-item pool when a rebalance work item was queued behind it.

Inline batch refill/drain + direct cross-CPU scavenging achieves the same self-balancing
behavior with lower worst-case latency (sub-microsecond vs tens of microseconds), zero
background threads, and complete `DISPATCH_LEVEL` safety.

---

## 6. Epoch Integration

### 6.1 Current Flow

```
Hash table insert
  └─► ebpf_epoch_allocate_with_tag(value_size, tag)
        └─► cxplat_allocate(value_size + header_size, tag)   // Pool alloc
              └─► Return ptr past header

Hash table delete
  └─► ebpf_epoch_free(value_ptr)
        └─► Stamp freed_epoch on header
        └─► Insert into per-CPU epoch free list
              └─► (later) _ebpf_epoch_release_free_list → cxplat_free(header)
```

### 6.2 Implemented Flow with Memory Manager

```
LRU Hash table create
  └─► Compute value_data_size = value_size + supplemental_value_size
  └─► block_size = ebpf_epoch_memory_manager_block_size(value_data_size)
  └─► block_count = max_entries * 2   // 2x for in-flight deferred frees
  └─► ebpf_memory_manager_initialize(&mgr, block_count, block_size)
  └─► Pass mgr via hash_table_creation_options.memory_manager

Hash table insert (value allocation)
  └─► _ebpf_hash_table_allocate_value(hash_table)
        ├─► ebpf_epoch_allocate_from_manager(mgr)       // Non-blocking, DISPATCH_LEVEL-safe
        │     └─► ebpf_memory_manager_allocate(mgr)     // Fast path + global refill + direct scavenge
        │           └─► Return pre-allocated block (or NULL if exhausted)
        └─► If NULL: fallback to hash_table->allocate() // Regular epoch alloc
  └─► Copy value; if recycled from memory_manager and supplemental_value_size > 0,
      zero supplemental bytes (e.g., ebpf_lru_entry_t metadata).

Hash table delete/update (value free, deferred)
  └─► _ebpf_hash_table_free_value(hash_table, ptr)
        ├─► Check ebpf_epoch_managed_block_belongs_to_manager(mgr, ptr)
        ├─► If owned: ebpf_epoch_free_to_manager(mgr, ptr)  // Deferred
        │     └─► (later) _ebpf_epoch_release_free_list
        │           └─► ebpf_memory_manager_free(mgr, block) // Return to pool
        └─► If not owned: hash_table->free(ptr)  // Regular epoch free

Hash table destroy (immediate free, no concurrent readers)
  └─► _ebpf_hash_table_free_value_immediate(hash_table, ptr)
        ├─► If owned: ebpf_epoch_free_to_manager_immediate(mgr, ptr)
        │     └─► ebpf_memory_manager_free(mgr, block) // Direct return
        └─► If not owned: hash_table->free(ptr)

LRU Hash table destroy
  └─► ebpf_hash_table_destroy()   // Immediate frees for remaining entries
  └─► Schedule epoch work item: _ebpf_memory_manager_deferred_uninitialize
        └─► (later, after all epoch-deferred frees complete)
              └─► ebpf_memory_manager_uninitialize(mgr)
```

**Key design decisions:**

1. **Non-blocking allocation at `DISPATCH_LEVEL`:** The hash table uses `ebpf_epoch_allocate_from_manager`,
   which is non-blocking and safe while holding the hash bucket spin lock at `DISPATCH_LEVEL`. It checks
   the local per-CPU stack, batch-refills from the global pool, and performs direct cross-CPU scavenging
   before falling back to `hash_table->allocate` (regular pool allocator) if all pre-allocated blocks are
   live or held by in-flight epoch-deferred frees.

2. **Supplemental metadata zeroing on recycled blocks:** Because recycled pool blocks retain previous
   contents for fast-path performance, `_ebpf_hash_table_replace_bucket` zeroes the `supplemental_value_size`
   tail when `value != NULL` and `memory_manager != NULL`. This preserves the invariant required by
   `_initialize_lru_entry` (which expects zero-initialized `ebpf_lru_entry_t` generation fields).

3. **Ownership-based free routing:** Since fallback allocations come from the regular pool allocator,
   the free path must determine whether a block belongs to the memory manager or was allocated via
   fallback. `ebpf_epoch_managed_block_belongs_to_manager` verifies the raw header pointer falls on a
   valid `block_stride` boundary within `[raw_allocation, raw_allocation + N * block_stride)`.

4. **Immediate free during destroy:** `ebpf_hash_table_destroy` uses `_ebpf_hash_table_free_value_immediate`
   which returns blocks directly to the memory manager (bypassing epoch deferral). This is safe because
   there are no concurrent readers during destroy.

5. **Pre-allocated deferred memory manager teardown:** The memory manager cannot be uninitialized immediately
   in the map's delete path because previously-deleted entries may still be in other CPUs' epoch free lists.
   The epoch work item (`memory_manager_cleanup_work_item`) is pre-allocated during `_create_lru_hash_map`
   (and canceled on creation error), so `_delete_lru_hash_map` schedules teardown infallibly without
   allocating memory or risking fallback-to-immediate teardown under OOM / fault injection.

### 6.3 Epoch Allocation Header Extension

A new allocation type is added:

```c
typedef enum _ebpf_epoch_allocation_type
{
    EBPF_EPOCH_ALLOCATION_MEMORY,
    EBPF_EPOCH_ALLOCATION_WORK_ITEM,
    EBPF_EPOCH_ALLOCATION_SYNCHRONIZATION,
    EBPF_EPOCH_ALLOCATION_MEMORY_CACHE_ALIGNED,
    EBPF_EPOCH_ALLOCATION_MANAGED,               // NEW
} ebpf_epoch_allocation_type_t;
```

The `ebpf_epoch_allocation_header_t` is **not** prepended by the memory manager itself (the blocks are pre-allocated without headers). Instead, the **epoch layer** allocates a small header wrapper or embeds the header at the start of each managed block.

**Design option (recommended):** Reserve `sizeof(ebpf_epoch_allocation_header_t)` at the **beginning of each pre-allocated block**. The block size passed to `ebpf_memory_manager_initialize` is `user_size + sizeof(ebpf_epoch_allocation_header_t)`. The epoch layer then:
- On allocate: gets a block from the manager, initializes the header, returns `block + sizeof(header)` to the caller.
- On free: receives `ptr`, backs up to header, stamps `freed_epoch`, inserts into the epoch free list.
- On epoch release: recognizes `EBPF_EPOCH_ALLOCATION_MANAGED`, calls `ebpf_memory_manager_free(mgr, block)` instead of `cxplat_free`.

This keeps the managed header inline with the block, preserving cache locality and avoiding a separate header allocation.

### 6.4 New Epoch APIs

```c
// Stored in the epoch header for managed allocations.
// Allows the release path to call back into the correct manager.
typedef struct _ebpf_epoch_managed_allocation_header
{
    ebpf_epoch_allocation_header_t base;
    ebpf_memory_manager_t* manager;         // Back-pointer to owning manager.
    void* reserved;                         // Padding to keep header 16-byte aligned (48 bytes on 64-bit).
} ebpf_epoch_managed_allocation_header_t;

// Allocate a block from a memory manager, under epoch control.
// Uses ebpf_memory_manager_allocate (may trigger synchronous rebalance).
_Must_inspect_result_
_Ret_writes_maybenull_(block_size) void*
ebpf_epoch_allocate_from_manager(_Inout_ ebpf_memory_manager_t* manager);

// Non-blocking variant — uses ebpf_memory_manager_try_allocate.
// Returns NULL immediately if pool is exhausted, without synchronous rebalance.
_Must_inspect_result_
_Ret_writes_maybenull_(block_size) void*
ebpf_epoch_try_allocate_from_manager(_Inout_ ebpf_memory_manager_t* manager);

// Free a block back to a memory manager, under epoch control (deferred).
void
ebpf_epoch_free_to_manager(
    _Inout_ ebpf_memory_manager_t* manager,
    _Frees_ptr_ void* block);

// Free a block back to a memory manager immediately (non-deferred).
// Use only when there are no concurrent readers (e.g., during hash table destroy).
void
ebpf_epoch_free_to_manager_immediate(
    _Inout_ ebpf_memory_manager_t* manager,
    _Frees_ptr_ void* block);

// Compute the memory manager block size needed for a given usable payload size.
// Includes the internal epoch managed allocation header.
size_t
ebpf_epoch_memory_manager_block_size(size_t usable_size);

// Check if a user-visible block (as returned by ebpf_epoch_allocate_from_manager)
// belongs to the given memory manager's pool.
bool
ebpf_epoch_managed_block_belongs_to_manager(
    _In_ const ebpf_memory_manager_t* manager,
    _In_ const void* block);
```

### 6.5 Changes to `_ebpf_epoch_release_free_list`

Add a case for the new type:

```c
case EBPF_EPOCH_ALLOCATION_MANAGED: {
    ebpf_epoch_managed_allocation_header_t* managed_header =
        CONTAINING_RECORD(header, ebpf_epoch_managed_allocation_header_t, base);
    ebpf_memory_manager_free(managed_header->manager, managed_header);
    break;
}
```

### 6.6 Hash Table Integration

The hash table natively supports an optional memory manager for value data allocations.

**Changes to `ebpf_hash_table_creation_options_t`:**

```c
typedef struct _ebpf_hash_table_creation_options
{
    // ... existing fields ...
    ebpf_memory_manager_t* memory_manager; // Optional memory manager for value data.
                                           // When set, value allocations use the pool.
                                           // Bucket allocations always use the regular allocator.
} ebpf_hash_table_creation_options_t;
```

**Changes to `ebpf_hash_table_t` (internal):**

A `memory_manager` pointer is stored in the hash table struct. Three internal helpers route
value allocations and frees:

```c
// Allocate value data: try memory manager first (non-blocking, DISPATCH_LEVEL-safe),
// fall back to regular allocator if exhausted.
static void* _ebpf_hash_table_allocate_value(const ebpf_hash_table_t* hash_table)
{
    if (hash_table->memory_manager) {
        void* block = ebpf_epoch_allocate_from_manager(hash_table->memory_manager);
        if (block != NULL) return block;
        // Pool exhausted — fall back to regular allocator.
    }
    return hash_table->allocate(hash_table->value_size + hash_table->supplemental_value_size,
                                hash_table->allocation_tag);
}

// Free value data: check ownership to route correctly.
static void _ebpf_hash_table_free_value(const ebpf_hash_table_t* hash_table, void* value)
{
    if (hash_table->memory_manager &&
        ebpf_epoch_managed_block_belongs_to_manager(hash_table->memory_manager, value))
        ebpf_epoch_free_to_manager(hash_table->memory_manager, value);
    else
        hash_table->free(value);
}

// Immediate free for use during ebpf_hash_table_destroy (no concurrent readers).
static void _ebpf_hash_table_free_value_immediate(const ebpf_hash_table_t* hash_table, void* value)
{
    if (hash_table->memory_manager &&
        ebpf_epoch_managed_block_belongs_to_manager(hash_table->memory_manager, value))
        ebpf_epoch_free_to_manager_immediate(hash_table->memory_manager, value);
    else
        hash_table->free(value);
}
```

**Ownership check rationale:** When the memory manager pool is temporarily exhausted (blocks held by
epoch-deferred frees), the allocator falls back to `ebpf_epoch_allocate_with_tag`. These fallback blocks
live outside the memory manager's contiguous allocation. The free path must check ownership to route
each block to the correct free function. `ebpf_epoch_managed_block_belongs_to_manager` performs this
check by verifying the block's raw pointer falls within `[raw_allocation, raw_allocation + N * block_size)`.

### 6.7 LRU Hash Table Integration

The LRU hash table (`BPF_MAP_TYPE_LRU_HASH` and `BPF_MAP_TYPE_LRU_PERCPU_HASH`) is the first
consumer of the memory manager. Regular `BPF_MAP_TYPE_HASH` maps are unchanged.

**Creation (`_create_lru_hash_map`):**

```c
// Compute the block size: epoch managed header + value + supplemental (LRU metadata).
size_t value_data_size = map_definition->value_size + supplemental_value_size;
size_t block_size = ebpf_epoch_memory_manager_block_size(value_data_size);

// Allocate 2x max_entries to handle in-flight deferred frees during update operations.
uint32_t block_count = map_definition->max_entries * 2;
ebpf_memory_manager_initialize(&memory_manager, block_count, block_size);

// Pass to hash table via options.
options.memory_manager = memory_manager;
```

**Why 2x `max_entries`:** When a value is updated, the new value is allocated before the old value
is freed (deferred via epoch). Both temporarily consume a block. Under rapid updates, multiple old
values can accumulate in the epoch free list. The 2x factor provides headroom for this transient
state. If the pool is still exhausted, the fallback allocator handles the overflow.

**Deletion (`_delete_lru_hash_map`):**

```c
static void _delete_lru_hash_map(ebpf_core_map_t* map)
{
    ebpf_core_lru_map_t* lru_map = ...;
    ebpf_epoch_work_item_t* cleanup_work_item = lru_map->memory_manager_cleanup_work_item;
    lru_map->memory_manager_cleanup_work_item = NULL;

    // Destroy hash table — remaining entries freed immediately (non-deferred).
    ebpf_hash_table_destroy(lru_map->core_map.data);
    ebpf_epoch_free_cache_aligned(map);

    // Schedule pre-allocated deferred memory manager teardown work item.
    // This ensures all prior epoch-deferred frees have been processed
    // before the memory manager is uninitialized, and cannot fail under OOM.
    if (cleanup_work_item) {
        ebpf_epoch_schedule_work_item(cleanup_work_item);
    }
}
```

**Why deferred teardown:** The map's delete function is called from an epoch work item (the object's
ref-count-zeroed callback). Calling `ebpf_epoch_synchronize()` from this context would deadlock.
Previously-deleted entries may still be in the epoch free list as deferred frees. Scheduling the
memory manager uninitialize as an epoch work item ensures it runs after those deferred frees complete.

---

## 7. Concurrency Model

| Operation | IRQL | Synchronization |
|-----------|------|-----------------|
| Per-CPU alloc/free (fast path) | DISPATCH_LEVEL | Uncontended per-CPU `KSPIN_LOCK` (`KeAcquireSpinLockAtDpcLevel`). |
| Batch refill / drain with global pool | DISPATCH_LEVEL | `per_cpu[cpu_id].lock` -> `global_pool.lock` (strict lock order). |
| Direct cross-CPU scavenge (`allocate` Tier 3) | DISPATCH_LEVEL | Releases own per-CPU lock first; `ReadAcquire` peek on `victim->head`; then `victim->lock` -> `global_pool.lock`. |
| Initialize / Uninitialize | PASSIVE_LEVEL | Single-threaded by contract (startup/shutdown); no background worker to wait on. |

### 7.1 Lock Ordering & Deadlock Freedom

1. Caller raises IRQL to `DISPATCH_LEVEL` via `ebpf_raise_irql_to_dispatch_if_needed()` (no-op if already at `DISPATCH_LEVEL`).
2. Strict lock hierarchy: `per_cpu[*].lock` < `global_pool.lock`.
3. No code path ever acquires two `per_cpu` locks simultaneously (the local `entry->lock` is released before scavenging remote CPUs).
4. Because no background work items or synchronous waits are used, all allocation and free operations complete strictly at `DISPATCH_LEVEL` without blocking.

---

## 8. Memory Layout

All N blocks are allocated in a single contiguous region for cache-friendliness and to minimize fragmentation:

```
┌─────────────────────────────────────────────────────────┐
│                    raw_allocation                       │
│                                                         │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐    ┌──────────┐│
│  │ Block  0 │ │ Block  1 │ │ Block  2 │ ...│ Block N-1││
│  │ (S bytes)│ │ (S bytes)│ │ (S bytes)│    │ (S bytes)││
│  └──────────┘ └──────────┘ └──────────┘    └──────────┘│
│                                                         │
│  S includes epoch header + usable payload               │
└─────────────────────────────────────────────────────────┘
```

Within each block (when used with epoch integration):

```
┌───────────────────────────────────────────────┐
│     ebpf_epoch_managed_allocation_header_t    │
│  ┌──────────────────────────────────────────┐ │
│  │ list_entry  | freed_epoch | entry_type   │ │
│  │ manager*                                 │ │
│  └──────────────────────────────────────────┘ │
│─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ │
│            Usable payload                     │
│        (returned to caller)                   │
└───────────────────────────────────────────────┘
```

---

## 9. Per-CPU Array as LIFO Stack

The per-CPU array operates as a simple index-based stack:

```
slots:  [ ptr3 | ptr7 | ptr1 | ---- | ---- ]
                        ^head=3

Allocate: head-- → return slots[2] (ptr1)
          [ ptr3 | ptr7 | ---- | ---- | ---- ]
                   ^head=2

Free(ptrX): slots[head] = ptrX → head++
          [ ptr3 | ptr7 | ptrX | ---- | ---- ]
                          ^head=3
```

This gives O(1) alloc and free with excellent cache behavior (sequential access near the top of the stack).

---

## 10. Failure Modes & Edge Cases

| Scenario | Behavior |
|----------|----------|
| All N blocks in use | `ebpf_memory_manager_allocate` returns `NULL`. Caller handles as out-of-memory. Before returning NULL, a synchronous rebalance is attempted to scavenge blocks from other CPUs (see Section 4.2 step 6). NULL is only returned when all N blocks are genuinely in use system-wide. |
| Per-CPU and global empty, but blocks on other CPUs | Synchronous rebalance (Section 4.2.2) redistributes blocks from full CPUs into the requesting CPU's list and global pool. Allocation is retried once after rebalance. This prevents false allocation failures caused by cross-CPU free patterns. |
| Free called on wrong manager | Undefined behavior. Debug builds can validate by checking if the block address falls within `[raw_allocation, raw_allocation + N*S)`. |
| Uninitialize with outstanding blocks | `ASSERT` fires. All blocks must be returned before teardown. With epoch integration, caller must call `ebpf_epoch_synchronize()` first to drain deferred frees. |
| Rebalance fails to run | Alloc/free still work via global pool fallback. Next alloc/free will re-trigger rebalance. The `rebalance_pending` flag prevents queue flooding. |
| Single-CPU system | `cpu_count = 1`. Per-CPU array gets 80% of blocks, global gets 20%. Rebalancing is a no-op (only one CPU). |

---

## 11. File Structure

```
libs/runtime/
├── ebpf_memory.h       // Public API: initialize, allocate, try_allocate, free, uninitialize, owns_block
├── ebpf_memory.c       // Implementation: per-CPU spin-locked stacks, global pool, batch refill/drain, direct scavenge
├── ebpf_epoch.h        // Extended with epoch-managed allocation APIs
├── ebpf_epoch.c        // Extended _ebpf_epoch_release_free_list with MANAGED case
├── ebpf_hash_table.h   // Extended with optional memory_manager field in creation options
├── ebpf_hash_table.c   // Value alloc/free routed through memory manager when set

libs/execution_context/
├── ebpf_maps.c         // LRU hash map creation/deletion uses memory manager
```

---

## 12. Testing Strategy

| Test | Description |
|------|-------------|
| Basic alloc/free | Initialize(N=100, S=64). Allocate 100 blocks, free 100 blocks, uninitialize. |
| Over-allocation | Allocate N+1 blocks; verify N+1th returns NULL. |
| Cross-CPU free | Allocate on CPU 0, free on CPU 1. Verify block lands in CPU 1's per-CPU list or global pool. |
| Rebalance trigger | Allocate all blocks from CPU 0 (draining its per-CPU list), verify rebalance runs and refills. |
| Epoch integration | Use `ebpf_epoch_allocate_from_manager` / `ebpf_epoch_free_to_manager`. Verify deferred reclamation works (block not returned to pool until epoch advances). |
| Stress test | Multi-threaded alloc/free storm across all CPUs. Verify no corruption, no leaks. |
| Uninitialize assertion | Free only N-1 blocks, then uninitialize. Verify assertion fires. |

### 12.1 Unit Tests

All unit tests run under usersim (user-mode simulation of kernel APIs) and use Catch2. Each test initializes and uninitializes its own `ebpf_memory_manager_t` instance. Tests use `ebpf_set_current_thread_affinity()` to pin threads to specific CPUs.

#### 12.1.1 Single Thread – All Allocations on a Single CPU

**Test:** `memory_manager_single_cpu_alloc_free`

```
1. Initialize manager with N=100, S=64 on a system with P CPUs.
2. Pin thread to CPU 0.
3. Allocate N blocks, storing each returned pointer.
4. Verify all N pointers are non-NULL and unique.
5. Verify allocation N+1 returns NULL (pool exhausted).
6. Free all N blocks (still pinned to CPU 0).
7. Allocate N blocks again – verify all succeed (blocks recycled).
8. Free all N blocks.
9. Uninitialize – verify assertion passes (all blocks returned).
```

**Validates:** Fast-path alloc/free on a single per-CPU list; LIFO stack correctness; exhaustion returns NULL; blocks are reusable after free.

#### 12.1.2 Single Thread – Allocate on CPU 0, Free on CPU 1

**Test:** `memory_manager_cross_cpu_free`

```
1. Initialize manager with N=100, S=64.
2. Pin thread to CPU 0.
3. Allocate 2 blocks (block_a, block_b) on CPU 0.
4. Re-pin thread to CPU 1.
5. Free block_a on CPU 1.
6. Free block_b on CPU 1.
7. Verify: block_a and block_b are now in CPU 1's per-CPU list
   (or in the global pool if CPU 1's list was full).
8. Re-pin thread to CPU 1. Allocate 2 blocks – verify one or both
   of {block_a, block_b} are returned (LIFO recycling on CPU 1).
9. Free all outstanding blocks, uninitialize.
```

**Validates:** Cross-CPU free path; blocks migrate to the freeing CPU's per-CPU list; freed blocks are allocatable from the new CPU.

#### 12.1.3 Single Thread – Alloc-Alloc-Free Loop on a Single CPU

**Test:** `memory_manager_alloc_alloc_free_loop`

```
1. Initialize manager with N=100, S=64.
2. Pin thread to CPU 0.
3. Repeat 1000 iterations:
     a. Allocate block_a.
     b. Allocate block_b.
     c. Free block_a.
     d. Verify block_b is still valid (write + read a known pattern).
4. Free all remaining outstanding blocks.
5. Uninitialize – verify all N blocks returned.
```

**Validates:** Interleaved alloc/free does not corrupt the LIFO stack; partial free does not affect other live blocks; head index stays consistent across mixed operations; no leaks after many iterations.

#### 12.1.4 Multiple Threads – Parallel Allocations on Different CPUs

**Test:** `memory_manager_parallel_alloc_different_cpus`

```
1. Initialize manager with N=800, S=64 on P=4 CPUs.
   (Per-CPU capacity ≈ 160 each, global ≈ 160.)
2. Launch P threads, one per CPU (thread i pinned to CPU i).
3. Each thread allocates 100 blocks, stores pointers in a thread-local array.
4. Barrier – wait for all threads to complete allocation phase.
5. Verify: total of P×100 allocations succeeded (no NULLs).
6. Verify: no pointer appears in more than one thread's array (no duplicates
   across CPUs).
7. Each thread frees its 100 blocks (still pinned to its CPU).
8. Barrier – wait for all threads to complete free phase.
9. Uninitialize – verify all N blocks returned.
```

**Validates:** Per-CPU fast paths operate independently without contention; no cross-CPU corruption under parallel load; each CPU's LIFO stack is isolated.

#### 12.1.5 Multiple Threads – Parallel Allocs and Frees on Multiple CPUs

**Test:** `memory_manager_parallel_alloc_free_stress`

```
1. Initialize manager with N=1000, S=64 on P=4 CPUs.
2. Launch P threads, each pinned to a different CPU.
3. Each thread runs 10,000 iterations:
     a. Allocate a block. If NULL, skip to (c).
     b. Write a per-thread marker pattern into the block.
     c. With 50% probability, pick a random previously allocated block
        (from this thread's list) and free it.
4. After the loop, each thread frees all remaining blocks it holds.
5. Barrier – wait for all threads.
6. Uninitialize – verify all N blocks returned.
7. Verify: no block ever contained a corrupted marker (i.e., no block was
   handed out to two threads simultaneously).
```

**Validates:** Concurrent alloc/free across CPUs under contention; global pool spin lock correctness; rebalance triggers function correctly; no double-allocation, no use-after-free, no leaks.

#### 12.1.6 Additional Corner-Case Unit Tests

| Test Name | Description |
|-----------|-------------|
| `memory_manager_zero_blocks` | Initialize with N=0. Verify allocate immediately returns NULL. Uninitialize succeeds. |
| `memory_manager_single_block` | Initialize with N=1. Allocate succeeds, second allocate returns NULL, free, re-allocate succeeds. |
| `memory_manager_single_cpu_system` | Initialize on a 1-CPU system (or mock `ebpf_get_cpu_count()=1`). Verify all alloc/free works without rebalance issues. Global pool has 20% of blocks, per-CPU has 80%. |
| `memory_manager_exhaust_and_rebalance` | Pin to CPU 0, allocate until per-CPU list and global pool are empty (blocks exist on other CPUs from prior cross-CPU frees). Verify synchronous rebalance fires and allocation succeeds. |
| `memory_manager_free_wrong_block` | (Debug build only) Free a pointer not within `[raw_allocation, raw_allocation + N*S)`. Verify assertion fires or error is returned. |
| `memory_manager_uninitialize_outstanding` | Allocate N blocks, free only N-1, call uninitialize. Verify assertion fires (debug) indicating a leak. |
| `memory_manager_double_free` | (Debug build only) Free the same block twice. Verify assertion fires or corruption is detected. |
| `memory_manager_alloc_after_uninitialize` | Uninitialize the manager, then attempt allocate. Verify crash or assertion (use-after-free detection in debug builds). |
| `memory_manager_rebalance_no_op_single_cpu` | On a 1-CPU system, trigger a rebalance. Verify it completes without error and block distribution is unchanged. |
| `memory_manager_cross_cpu_free_triggers_rebalance` | Allocate all blocks on CPU 0, free all on CPU 1 (filling CPU 1's list). Allocate on CPU 0 – per-CPU empty, global empty. Verify synchronous rebalance scavenges blocks from CPU 1 and allocation succeeds. |
| `memory_manager_epoch_integration_deferred_free` | Use `ebpf_epoch_allocate_from_manager` to allocate a block. Call `ebpf_epoch_free_to_manager` to free it. Verify the block is NOT returned to the pool until the epoch advances. Advance epoch, verify block is back in the pool. |
| `memory_manager_epoch_integration_multiple_epochs` | Allocate and free blocks across multiple epoch generations. Verify blocks are reclaimed in the correct epoch order and all are eventually returned. |
| `memory_manager_large_block_size` | Initialize with S=4096 (page-sized blocks) and N=16. Run basic alloc/free cycle. Verify correctness with large block sizes. |
| `memory_manager_contiguous_allocation_check` | After initialize, verify all N block pointers are contiguous (each at offset `i * S` from `raw_allocation`). Confirms single contiguous allocation layout. |

### 12.2 Performance Tests

Performance tests measure allocation and free latencies under controlled conditions, compute percentile distributions, and compare against the baseline on-demand allocator (`cxplat_allocate`/`cxplat_free`). These tests run using the `ebpf_performance` test infrastructure.

#### 12.2.1 Methodology

```
For each test scenario:
  1. Initialize the memory manager (excluded from timing).
  2. Warm up: run 1,000 alloc/free cycles (excluded from timing).
  3. Measurement phase: run M iterations (M=100,000 or more).
     - Record the timestamp (via QueryPerformanceCounter or KeQueryPerformanceCounter)
       before and after each allocate and each free call.
     - Store per-operation latencies in a pre-allocated array.
  4. Compute statistics from the latency array:
       - p50, p90, p99, p99.9, p99.99 percentiles
       - min, max, mean, standard deviation
  5. Run the same scenario using cxplat_allocate/cxplat_free as baseline.
  6. Report results as a comparison table.
```

**Timer requirements:**
- Use high-resolution performance counter (`QueryPerformanceCounter` in user-mode, `KeQueryPerformanceCounter` in kernel-mode).
- Ensure timer granularity is ≤ 100 ns. If not, batch multiple operations and divide.

#### 12.2.2 Test Scenarios

##### Scenario P1: Single-CPU Sequential Alloc/Free

```
Setup: N=10,000, S=64, pin thread to CPU 0.
Loop M times:
    t0 = now()
    block = ebpf_memory_manager_allocate(mgr)
    t1 = now()
    ebpf_memory_manager_free(mgr, block)
    t2 = now()
    alloc_latencies[i] = t1 - t0
    free_latencies[i]  = t2 - t1

Baseline: Same loop with cxplat_allocate / cxplat_free.
Report: Percentile table for alloc and free latencies (MM vs baseline).
```

##### Scenario P2: Single-CPU Burst Allocation Then Burst Free

```
Setup: N=10,000, S=64, pin thread to CPU 0.
Phase 1 – Allocate burst:
    For i in [0, N):
        t0 = now()
        blocks[i] = ebpf_memory_manager_allocate(mgr)
        t1 = now()
        alloc_latencies[i] = t1 - t0
Phase 2 – Free burst:
    For i in [0, N):
        t0 = now()
        ebpf_memory_manager_free(mgr, blocks[i])
        t1 = now()
        free_latencies[i] = t1 - t0

Baseline: Same with cxplat_allocate / cxplat_free.
Report: Percentile table. Note latency changes as per-CPU list drains
        and global pool fallback kicks in.
```

##### Scenario P3: Multi-CPU Parallel Alloc/Free Throughput

```
Setup: N=10,000, S=64, P threads each pinned to a different CPU.
Each thread runs M/P iterations:
    t0 = now()
    block = ebpf_memory_manager_allocate(mgr)
    t1 = now()
    ebpf_memory_manager_free(mgr, block)
    t2 = now()
    alloc_latencies[thread][i] = t1 - t0
    free_latencies[thread][i]  = t2 - t1

Baseline: Same with cxplat_allocate / cxplat_free.
Report: Per-thread and aggregate percentile tables.
        Measure total wall-clock time for aggregate throughput (ops/sec).
```

##### Scenario P4: Cross-CPU Alloc/Free (Asymmetric Workload)

```
Setup: N=10,000, S=64, 2 threads.
Thread A (pinned to CPU 0): Allocates blocks, pushes to shared queue.
Thread B (pinned to CPU 1): Pops blocks from shared queue, frees them.

Thread A loop (M iterations):
    t0 = now()
    block = ebpf_memory_manager_allocate(mgr)
    t1 = now()
    alloc_latencies[i] = t1 - t0
    enqueue(block)

Thread B loop (M iterations):
    block = dequeue()  // wait if empty
    t0 = now()
    ebpf_memory_manager_free(mgr, block)
    t1 = now()
    free_latencies[i] = t1 - t0

Baseline: Same with cxplat_allocate / cxplat_free.
Report: Separate alloc/free percentile tables.
        Track how often slow path (global pool fallback) is hit.
        Track rebalance trigger count during the test.
```

##### Scenario P5: Multi-CPU Contended Alloc/Free (Near Exhaustion)

```
Setup: N=P*10 (just enough blocks per CPU), S=64, P threads.
Each thread runs M iterations:
    block = ebpf_memory_manager_allocate(mgr)
    if block != NULL:
        // Hold block for a random short duration.
        ebpf_memory_manager_free(mgr, block)
    Record alloc latency and whether NULL was returned.

Report: Percentile table for alloc latency.
        Count of NULL returns (allocation failures).
        Count of global pool fallbacks and rebalance triggers.
```

#### 12.2.3 Reporting Format

Each scenario produces a table like:

```
Scenario: P1 – Single-CPU Sequential Alloc/Free (M=100,000, N=10,000, S=64)

                  Memory Manager          cxplat_allocate         Speedup
             ┌────────────────────┬────────────────────┬──────────────────┐
  Allocate   │                    │                    │                  │
    min      │            X ns    │            X ns    │       X.Xx       │
    p50      │            X ns    │            X ns    │       X.Xx       │
    p90      │            X ns    │            X ns    │       X.Xx       │
    p99      │            X ns    │            X ns    │       X.Xx       │
    p99.9    │            X ns    │            X ns    │       X.Xx       │
    p99.99   │            X ns    │            X ns    │       X.Xx       │
    max      │            X ns    │            X ns    │       X.Xx       │
    mean     │            X ns    │            X ns    │       X.Xx       │
    stddev   │            X ns    │            X ns    │                  │
  ───────────┼────────────────────┼────────────────────┼──────────────────┤
  Free       │                    │                    │                  │
    min      │            X ns    │            X ns    │       X.Xx       │
    p50      │            X ns    │            X ns    │       X.Xx       │
    ...      │                    │                    │                  │
             └────────────────────┴────────────────────┴──────────────────┘

  Throughput:  MM: X,XXX,XXX ops/sec    Baseline: X,XXX,XXX ops/sec
  Slow-path hits:  global fallback: X    rebalance triggers: X
```

#### 12.2.4 Success Criteria

| Metric | Target |
|--------|--------|
| Fast-path alloc p50 | ≤ 50 ns |
| Fast-path free p50 | ≤ 50 ns |
| Fast-path alloc p99 | ≤ 200 ns |
| Speedup vs `cxplat_allocate` at p50 | ≥ 5x |
| Slow-path (global fallback) frequency | ≤ 5% of total allocations |
| Synchronous rebalance frequency | ≤ 0.1% of total allocations |
| Zero allocation failures | When total outstanding blocks < N |

---

## 13. Summary of Changes

| Component | Change |
|-----------|--------|
| **New: `ebpf_memory.h`** | Public API for memory manager (initialize, allocate, try_allocate, free, uninitialize, owns_block). |
| **New: `ebpf_memory.c`** | Full implementation with per-CPU spin-locked stacks, global pool, inline batch refill/drain, direct non-blocking cross-CPU scavenging, 16-byte block-stride alignment, and global-only mode for small block counts. |
| **`ebpf_epoch.c`** | Add `EBPF_EPOCH_ALLOCATION_MANAGED` case in `_ebpf_epoch_release_free_list`. Add `ebpf_epoch_allocate_from_manager`, `ebpf_epoch_try_allocate_from_manager`, `ebpf_epoch_free_to_manager`, `ebpf_epoch_free_to_manager_immediate`, `ebpf_epoch_memory_manager_block_size`, `ebpf_epoch_managed_block_belongs_to_manager`. |
| **`ebpf_epoch.h`** | Declare new epoch APIs. Extend `ebpf_epoch_allocation_type_t` enum. |
| **`ebpf_hash_table.h`** | Add optional `memory_manager` field to `ebpf_hash_table_creation_options_t`. |
| **`ebpf_hash_table.c`** | Add `memory_manager` to hash table struct. Route value allocations through memory manager with fallback. Ownership-based free routing. Immediate free during destroy. |
| **`ebpf_maps.c`** | LRU hash map (`BPF_MAP_TYPE_LRU_HASH`, `BPF_MAP_TYPE_LRU_PERCPU_HASH`) creates memory manager with 2x `max_entries` blocks (overflow-checked) and pre-allocates `memory_manager_cleanup_work_item` for infallible deferred teardown in `_delete_lru_hash_map`. Regular `BPF_MAP_TYPE_HASH` is unchanged. |

---

## Appendix A: Rebalance Sequence Diagram (Proposal A)

```
Alloc on CPU 2 finds per-CPU list empty
  │
  ▼
  Takes one block from global pool (under spin lock)
  │
  ▼
  Calls _ebpf_memory_trigger_rebalance()
  │   InterlockedCompareExchange(&rebalance_pending, 1, 0) == 0  → queue work item
  │
  ▼
  Work item runs at PASSIVE_LEVEL
  │
  ├── Compute target = total_available / cpu_count
  │
  ├── Phase 1: For each CPU i (via targeted DPC on CPU i):
  │     IF per_cpu[i].head > target:
  │       excess = head - target
  │       Lock global pool
  │       Move 'excess' blocks: per_cpu → global
  │       Unlock global pool
  │
  ├── Phase 2: For each CPU i (via targeted DPC on CPU i):
  │     IF per_cpu[i].head < target:
  │       deficit = target - head
  │       Lock global pool
  │       Move 'deficit' blocks: global → per_cpu
  │       Unlock global pool
  │
  └── InterlockedExchange(&rebalance_pending, 0)
```

## Appendix B: Comparison with Existing Patterns

| Aspect | Epoch Free List | Memory Manager |
|--------|----------------|----------------|
| Allocation source | `cxplat_allocate` (pool) every time | Pre-allocated pool; zero pool calls on fast path |
| Per-CPU structure | Linked list (`ebpf_list_entry_t`) | Index-based array (LIFO stack) |
| Synchronization | DISPATCH_LEVEL exclusion | Same for per-CPU; spin lock for global pool |
| Block size | Variable | Fixed (per manager instance) |
| Reclamation | Epoch-based deferred free | Immediate return to pool (epoch defers the return) |
| Inter-CPU messaging | `ebpf_timed_work_queue` | Targeted DPCs (or reuse `ebpf_timed_work_queue`) |

## Appendix C: Performance Analysis

This section compares the memory manager (pool-based) approach against the current on-demand allocation (`cxplat_allocate` / `ExAllocatePool2`) across steady-state and corner-case scenarios.

### C.1 Cost Model: Per-Operation Breakdown

| Operation | On-Demand (`cxplat_allocate`) | MM – Fast Path | MM – Slow Path 1 (global fallback) | MM – Slow Path 1 + Async Rebalance | MM – Slow Path 2 (sync rebalance) |
|-----------|-------------------------------|----------------|-------------------------------------|-------------------------------------|------------------------------------|
| **Allocate** | ~200–800 ns | ~10–20 ns (index decrement + pointer load at DISPATCH) | ~50–100 ns (spin lock on global pool) | ~50–100 ns + async DPC cost amortized | ~16–30 μs (synchronous DPC to all CPUs + retry). Rare: only when both per-CPU and global are empty but blocks exist on other CPUs. |
| **Free** | ~150–500 ns | ~10–20 ns (index increment + pointer store at DISPATCH) | ~50–100 ns (spin lock on global pool) | ~50–100 ns + async DPC cost amortized | N/A (free never triggers sync rebalance) |

The allocate path has **four tiers**, each progressively more expensive but also progressively rarer:

| Tier | Path | Estimated Latency | Expected Frequency |
|------|------|-------------------|--------------------|
| 1 | Per-CPU fast path | ~10–20 ns | ~98–99% of allocations |
| 2 | Global pool fallback + async rebalance | ~50–100 ns | ~1–2% of allocations |
| 3 | Synchronous rebalance + retry | ~16–30 μs | <0.01% of allocations (only under severe cross-CPU imbalance) |
| 4 | All N blocks in use → return NULL | ~16–30 μs (sync rebalance ran, confirmed nothing available) | Depends on sizing of N |

**Key takeaway:** The fast path is **10–40x faster** than on-demand allocation because it avoids the kernel pool allocator entirely — no spin locks, no free-list traversal, no page-table manipulation. Even the rare synchronous rebalance path (~16 μs) compares favorably when amortized: if it fires once per 10,000 allocations, the amortized impact is ~1.6 ns per allocation.

### C.2 Steady-State Performance

**Scenario:** Hash table with uniform insert/delete rate across all CPUs.

```
On-Demand:
  Insert: raise IRQL → pool lock → scan free list → allocate → lower IRQL
  Delete: epoch_free stamps header → (later) raise IRQL → pool lock → return to pool → lower IRQL
  Total per insert+delete cycle: ~400–1300 ns

Memory Manager:
  Insert: raise IRQL → slots[--head] → lower IRQL
  Delete: epoch_free stamps header → (later) slots[head++] = block
  Total per insert+delete cycle: ~20–40 ns
```

**With 100K ops/sec across 8 CPUs:**

| Metric | On-Demand | Memory Manager |
|--------|-----------|----------------|
| CPU cycles per op (est.) | 600–2400 | 30–60 |
| Pool lock contention | High (global pool lock per alloc/free) | None on fast path |
| Cache behavior | Poor (pool metadata scattered) | Excellent (LIFO stack → hot cache line) |

### C.3 Corner Case Analysis

#### Corner Case 1: Asymmetric Workload — One CPU Allocates, All CPUs Free

**Scenario:** CPU 0 performs all allocations (e.g., packet receive path), but packets are processed and freed on different CPUs after distribution.

```
Timeline:
  t=0: CPU 0 has 80% of blocks. Other CPUs have their shares.
  t=1: CPU 0 rapidly allocates, draining its per-CPU list.
  t=2: CPU 0 falls back to global pool → triggers rebalance.
  Meanwhile: CPUs 1–7 free blocks, filling their per-CPU lists.
  t=3: CPUs 1–7 per-CPU lists fill up → some frees go to global pool.
```

| Metric | On-Demand | Memory Manager |
|--------|-----------|----------------|
| Alloc latency (CPU 0) | ~200–800 ns (constant) | ~10–20 ns until per-CPU exhausted; then ~50–100 ns (global fallback); stable after async rebalance |
| Async rebalance overhead | N/A | One-time: ~2–10 μs (DPC to each CPU, O(cpu_count) messages, O(K) block transfers per CPU) |
| Async rebalance frequency | N/A | Low — once per full drain/fill cycle. With 1000 blocks and 8 CPUs (~100 per CPU), rebalance triggers every ~100 allocs without corresponding frees on that CPU. |
| Worst-case single alloc (global has blocks) | ~800 ns | ~100 ns (global pool fallback while async rebalance is pending) |
| Worst-case single alloc (global also empty) | ~800 ns | ~16–30 μs (synchronous rebalance: DPCs to all CPUs to scavenge blocks from their per-CPU lists, then retry). This only occurs when cross-CPU free patterns have drained both the local per-CPU list and the global pool while blocks sit on other CPUs. |
| **Net throughput impact** | Baseline | **Still faster.** Even with every 100th alloc hitting slow path 1, amortized cost ≈ 20 + (100/100) ≈ 21 ns. If 1 in 10,000 hits synchronous rebalance, add ≈ 2 ns amortized. Total ~23 ns vs 500 ns on-demand. |

**Proposal A vs B comparison for this case:**
- **Proposal A (fair-share):** Redistributes evenly — CPU 0 gets refilled, CPUs 1–7 get drained. Effective but may over-drain CPUs 1–7 if they also need blocks for new allocations.
- **Proposal B (watermark):** Only drains CPUs above high_watermark and refills CPUs below low_watermark. Better fit for asymmetric workloads because it preserves a working buffer on all CPUs.

#### Corner Case 2: Burst Allocation — All CPUs Allocate Simultaneously

**Scenario:** Burst of network traffic causes all CPUs to allocate blocks concurrently.

```
Timeline:
  t=0: All CPUs simultaneously allocate from their per-CPU lists.
  t=1: Multiple CPUs exhaust their per-CPU lists at ~the same time.
  t=2: Multiple CPUs contend on the global pool spin lock.
  t=3: Multiple CPUs trigger async rebalance, but InterlockedCmpXchg ensures only one runs.
  t=4: If global pool is also empty (extreme burst), first CPU to find it empty triggers
       synchronous rebalance. Other CPUs that reach step 6 concurrently will block on the
       rebalance_pending flag and retry after it completes.
```

| Metric | On-Demand | Memory Manager |
|--------|-----------|----------------|
| Contention point | Pool allocator lock (every alloc) | Global pool spin lock (only when per-CPU exhausted) |
| Contention frequency | Every operation | Only on slow path (~1 in 100 ops) |
| Spin lock hold time | Varies (pool allocator internals) | O(1) — single array index + pointer copy |
| Async rebalance storm risk | N/A | No risk — `InterlockedCompareExchange` coalesces concurrent triggers into one work item. |
| Sync rebalance storm risk | N/A | No risk — `InterlockedCompareExchange` on `rebalance_pending` ensures only one synchronous rebalance executes. Other CPUs that enter step 6 concurrently will see `rebalance_pending == 1` and can either spin-wait for it to complete or proceed directly to the retry (the rebalance running on another thread will redistribute blocks that the retrying CPU can then pick up). |
| **Worst case latency (global has blocks)** | ~800 ns + queued spin waits | ~100 ns + brief spin on global lock. On a fully contended 8-CPU system with all CPUs hitting slow path simultaneously, worst-case serialization ≈ 8 × 50 ns = 400 ns for the last CPU. Still better than on-demand. |
| **Worst case latency (global also empty)** | ~800 ns + queued spin waits | ~16–30 μs for the CPU that triggers synchronous rebalance. Other CPUs retry after it completes (~50–100 ns for the retry). Total worst-case for a single allocation in this scenario: ~30 μs. This is worse than on-demand for that single allocation, but (a) it is extremely rare, and (b) it prevents a false NULL return that would otherwise have failed the operation entirely. |

#### Corner Case 3: Rebalance During High-Frequency Alloc/Free

**Scenario:** Continuous high-rate alloc/free while rebalance DPCs are executing.

```
Concern: Rebalance DPC runs on CPU i at DISPATCH_LEVEL, modifying per_cpu[i].slots[].
         Meanwhile, normal alloc/free also wants to touch per_cpu[i] at DISPATCH_LEVEL.

Resolution: No conflict — the DPC runs on CPU i, and alloc/free also runs on CPU i.
            At DISPATCH_LEVEL, only one piece of code executes at a time on a given CPU.
            The DPC is the code that's running; no other alloc/free can execute concurrently.
```

| Metric | On-Demand | Memory Manager |
|--------|-----------|----------------|
| Interference | None (no rebalance concept) | None — DPC exclusion guarantees serialization on owning CPU. |
| Alloc/free latency during rebalance | Baseline | Normal alloc/free on other CPUs proceeds unaffected. On the CPU where the DPC is running, alloc/free is deferred until the DPC completes (microseconds). |
| DPC time per CPU | N/A | ~0.5–2 μs (move ~tens of blocks between per-CPU slots and global pool; each move is a pointer copy). |
| Total rebalance wall-clock | N/A | ~P × 2 μs serialized across P CPUs ≈ 16 μs for 8 CPUs. |

#### Corner Case 4: Nearly Full Pool — Allocation Pressure

**Scenario:** N-1 of N blocks are in use. Only 1 block remains.

| Metric | On-Demand | Memory Manager |
|--------|-----------|----------------|
| Behavior | Pool allocator may still succeed (OS has large pool) | Only 1 block available — whichever CPU gets it wins; others return NULL. |
| Fairness | OS pool is first-come-first-served | Same. The one remaining block is in either a per-CPU list or global pool. First allocator at DISPATCH wins. |
| Failure mode | OS pool exhaustion → BSOD risk or NULL return depending on flags | Clean NULL return; no OS pool impact. Pool is bounded. |
| **Advantage** | Elastic — can allocate beyond N | Bounded — hard cap at N blocks. This is by design (predictable memory footprint). |

**Important:** The memory manager trades elasticity for predictability. The caller must size N appropriately for the expected workload. If the workload exceeds N, allocations fail gracefully (return NULL).

**Note on false failures:** In an earlier version of this design, allocation could falsely return NULL when the local per-CPU list and global pool were both empty, even though blocks existed on other CPUs' per-CPU lists (due to cross-CPU free patterns). This is addressed in Section 4.2 (step 6) by performing a synchronous rebalance before declaring failure. The allocation now only returns NULL when all N blocks are genuinely in use across the entire system.

#### Corner Case 5: Free on Different CPU Than Allocate (Cross-CPU Free)

**Scenario:** Block allocated on CPU 0, freed on CPU 3.

```
On-Demand:
  Free goes through epoch deferred list on CPU 3.
  When epoch releases, cxplat_free() returns to the global pool allocator.
  Cost: ~150–500 ns at release time.

Memory Manager:
  Epoch deferred free goes to CPU 3's epoch free list.
  When epoch releases, ebpf_memory_manager_free() pushes the block into CPU 3's per-CPU slots.
  Block now lives on CPU 3 instead of CPU 0.
  Over time, this causes natural migration of blocks toward freeing CPUs.
  If imbalance exceeds thresholds, rebalance corrects.
  Cost: ~10–20 ns at release time.
```

This is the primary driver of rebalance triggers in real workloads. The async rebalance cost (~16 μs amortized over hundreds of operations) is negligible compared to the per-operation savings.

In extreme cases where cross-CPU free patterns drain both the allocating CPU's per-CPU list **and** the global pool, the synchronous rebalance (Section 4.2, step 6) kicks in. This costs ~16–30 μs for that one allocation but prevents a false NULL return. The key insight: without the synchronous scavenge, this scenario would have been a **failed allocation**; with it, the allocation succeeds at the cost of one DPC round-trip to all CPUs. Even in the worst case, this is far preferable to returning NULL when blocks are available.

### C.4 Rebalance Cost Summary by Proposal

| Metric | Proposal A (Fair-Share) | Proposal B (Watermark) | Proposal C (Work-Steal) |
|--------|------------------------|------------------------|-------------------------|
| **Async trigger frequency** | On any empty/full per-CPU list | On any empty/full per-CPU list | On alloc miss only (no trigger on full) |
| **Sync trigger frequency** | Only when per-CPU AND global are both empty (very rare) | Same | Same |
| **DPC count per async rebalance** | 2 × cpu_count (drain pass + fill pass) | cpu_count (single pass) | 1–2 (steal from neighbor only) |
| **DPC count per sync rebalance** | Same as async (but waited on) | Same as async (but waited on) | 1–2 (but waited on) |
| **Blocks moved per rebalance** | O(total_available) worst case | O(blocks beyond watermark) | O(K) where K is steal batch size |
| **Async rebalance wall-clock** | ~16 μs (8 CPUs) | ~8 μs (8 CPUs) | ~2 μs (1 DPC) |
| **Sync rebalance wall-clock** | ~16–30 μs (8 CPUs, includes wait) | ~8–16 μs (8 CPUs) | ~2–4 μs (1 DPC) |
| **Global lock hold time** | O(blocks_moved) × ~50 ns | Same | Same |
| **Steady-state overhead** | Near zero (rebalance rare) | Near zero | Near zero |
| **Worst-case async rebalance/sec** | ~1000 (if allocation rate per CPU ≈ per-CPU capacity/s) | ~1000 | ~1000 per CPU |
| **Worst-case sync rebalance/sec** | ≪100 (requires per-CPU AND global to be empty simultaneously) | ≪100 | ≪100 |
| **CPU overhead at 1000 async rebalance/sec** | ~16 ms/s = 1.6% of one CPU | ~8 ms/s = 0.8% | ~2 ms/s = 0.2% |
| **CPU overhead at 100 sync rebalance/sec** | ~3 ms/s = 0.3% of one CPU (blocking the caller) | ~1.6 ms/s = 0.16% | ~0.4 ms/s = 0.04% |
| **Recommended for** | General workloads, simplicity | Asymmetric workloads | Ultra-low-latency (not recommended v1) |

**Note on sync vs async rebalance trade-off:** The synchronous rebalance is the "last resort" before returning NULL. Its higher latency (~16–30 μs) is the price of correctness — without it, the allocator would falsely fail. Proposal C (work-stealing) minimizes this cost to ~2–4 μs by stealing from a single neighbor, but is more complex to implement correctly. For v1, Proposal A's synchronous rebalance latency is acceptable given its rarity (<0.01% of allocations).

### C.5 Memory Overhead Comparison

| Component | On-Demand | Memory Manager |
|-----------|-----------|----------------|
| Per-block overhead | `ebpf_epoch_allocation_header_t` (32 bytes) prepended on each alloc | `ebpf_epoch_managed_allocation_header_t` (~40 bytes) embedded in pre-allocated block |
| Pool metadata | OS pool allocator adds ~16–32 bytes per allocation (internal bookkeeping) | None — blocks pre-allocated in contiguous array |
| Per-CPU data structures | None (epoch has its own per-CPU free list) | `slots[]` array: `cpu_count × per_cpu_capacity × sizeof(void*)` ≈ 8 CPUs × 100 slots × 8 bytes = 6.4 KB |
| Global pool | None | `N × sizeof(void*)` ≈ 1000 × 8 = 8 KB |
| **Total overhead for 1000 blocks of 64 bytes** | ~48 KB pool metadata (estimated) + no upfront cost | ~14.4 KB data structures + 104 KB pre-allocated blocks (all upfront) |
| **Trade-off** | Pay-as-you-go; no upfront cost | Fixed upfront cost; zero per-operation overhead |

### C.6 Latency Distribution (Expected)

```
             On-Demand Allocation          Memory Manager Allocation
             ┌────────────────────┐        ┌────────────────────┐
             │                    │        │██████████████      │
    p50      │     ████           │        │██████████████ 15ns │
             │     ████  400ns    │        │██████████████      │
             │     ████           │        │                    │
    p99      │         ████       │        │                    │
             │         ████ 700ns │        │    █               │
             │         ████       │        │    █  80ns         │
    p99.9    │            ██      │        │    █               │
             │            ██ 1μs+ │        │      █  100ns      │
             │                    │        │                    │
   p99.99   │            ██      │        │        ▪  ~20μs    │
             │            ██ 2μs+ │        │   (sync rebalance) │
             └────────────────────┘        └────────────────────┘
                 Flat, high cost              Trimodal:
                 distribution                 fast path (98%),
                                              global fallback (1.99%),
                                              sync rebalance (<0.01%)
```

**Tail latency analysis:**
- **p50–p99:** The memory manager is **10–40x faster** than on-demand (~15 ns vs ~400–700 ns).
- **p99.9** (~100 ns, global pool fallback): Still lower than the on-demand allocator's **p50** (~400 ns).
- **p99.99** (~16–30 μs, synchronous rebalance): This is the only case where the memory manager is slower than on-demand for a single allocation. However, this path only triggers under severe cross-CPU imbalance where both the local per-CPU list and global pool are empty. Without the sync rebalance, this allocation would have **falsely returned NULL** — so the ~20 μs cost buys correctness, not just performance.
- **Amortized impact of p99.99:** At 1 sync rebalance per 10,000 allocations, the amortized cost is ~2 ns/alloc — negligible.

### C.7 When NOT to Use the Memory Manager

| Scenario | Recommendation |
|----------|----------------|
| Variable-size allocations | Use on-demand. Memory manager handles fixed-size blocks only. |
| Very low allocation rate (< 100/sec) | On-demand is fine; pool overhead is negligible at low rates. |
| Unknown or unbounded N | On-demand is elastic; memory manager requires a bounded N upfront. |
| Short-lived contexts | Setup/teardown cost of the manager (~N allocations) may not amortize. |
| Block size > 4 KB | Pool allocator handles large allocations efficiently; contiguous pre-allocation of many large blocks wastes physical memory. |
