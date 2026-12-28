// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include "ebpf_memory.h"

#include <ebpf_shared_framework.h>

// Pool tag for memory manager allocations.
#define EBPF_POOL_TAG_MEMORY_MANAGER 'mmbe'

// Minimum blocks per CPU for per-CPU mode. If total_block_count < this * cpu_count,
// fall back to global-only mode where all blocks live in a single spin-locked pool.
// This avoids unnecessary per-CPU overhead when there are too few blocks per CPU.
#define EBPF_MEMORY_MIN_BLOCKS_PER_CPU 8

// Alignment guaranteed for every block returned by the memory manager
// (16 bytes on 64-bit platforms, matching ExAllocatePool2 / MEMORY_ALLOCATION_ALIGNMENT).
#define EBPF_MEMORY_BLOCK_ALIGNMENT (sizeof(void*) * 2)

// ──────────────────────────────────────────────────────────────────────
// Internal data structures
// ──────────────────────────────────────────────────────────────────────

/**
 * @brief Per-CPU entry for the memory manager.
 * Cache-line aligned to avoid false sharing between CPUs.
 * Operates as a LIFO stack: slots[0..head-1] contain available blocks.
 *
 * Lock ordering invariant: whenever both a per-CPU lock and global_pool.lock
 * are held simultaneously, the per-CPU lock MUST be acquired first. No code
 * path ever holds more than one per-CPU lock at a time.
 */
#pragma warning(push)
#pragma warning(disable : 4324) // structure was padded due to alignment specifier
__declspec(align(EBPF_CACHE_LINE_SIZE)) typedef struct _ebpf_memory_per_cpu_entry
{
    KSPIN_LOCK lock;   ///< Uncontended on fast path; allows safe cross-CPU scavenge.
    void** slots;      ///< Array of pointers to free blocks.
    uint32_t capacity; ///< Total slots in this array.
    uint32_t head;     ///< Number of free blocks in this stack (0..capacity).
} ebpf_memory_per_cpu_entry_t;
#pragma warning(pop)

static_assert(sizeof(uint32_t) == sizeof(LONG), "ReadAcquire expects 32-bit LONG");

/**
 * @brief Global overflow/underflow pool protected by a spin lock.
 */
typedef struct _ebpf_memory_global_pool
{
    void** slots;      ///< Array of pointers to free blocks.
    uint32_t capacity; ///< = N (100% to handle worst case).
    uint32_t count;    ///< Number of blocks currently in the global pool.
    KSPIN_LOCK lock;   ///< Protects slots[] and count.
} ebpf_memory_global_pool_t;

/**
 * @brief Top-level memory manager context.
 */
typedef struct _ebpf_memory_manager
{
    size_t block_size;                            ///< Requested usable size of each block (S).
    size_t block_stride;                          ///< Aligned stride between consecutive blocks (>= S).
    uint32_t total_block_count;                   ///< Total number of pre-allocated blocks (N).
    uint32_t cpu_count;                           ///< Number of CPUs.
    void* raw_allocation;                         ///< Single contiguous allocation for all N blocks.
    ebpf_memory_per_cpu_entry_t* per_cpu_entries; ///< Array of per-CPU entries (NULL if global_only).
    ebpf_memory_global_pool_t global_pool;        ///< Global overflow/underflow pool.
    bool global_only;                             ///< true if all blocks in global pool (no per-CPU).
} ebpf_memory_manager_t;

// ──────────────────────────────────────────────────────────────────────
// Ownership & Initialization
// ──────────────────────────────────────────────────────────────────────

bool
ebpf_memory_manager_owns_block(_In_ const ebpf_memory_manager_t* context, _Pre_maybenull_ const void* block)
{
    if (context == NULL || block == NULL || context->raw_allocation == NULL || context->total_block_count == 0 ||
        context->block_stride == 0) {
        return false;
    }
    const uint8_t* raw = (const uint8_t*)context->raw_allocation;
    const uint8_t* ptr = (const uint8_t*)block;
    size_t total_bytes = (size_t)context->total_block_count * context->block_stride;
    if (ptr < raw || ptr >= raw + total_bytes) {
        return false;
    }
    return ((size_t)(ptr - raw) % context->block_stride) == 0;
}

_Must_inspect_result_ ebpf_result_t
ebpf_memory_manager_initialize(_Out_ ebpf_memory_manager_t** context, uint32_t block_count, size_t block_size)
{
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_memory_manager_t* mgr = NULL;
    uint32_t cpu_count;
    uint32_t i;
    size_t block_stride = 0;
    size_t raw_allocation_size = 0;
    size_t global_slots_size = 0;

    *context = NULL;

    // Allow block_count == 0; allocate will always return NULL.
    if (block_count > 0 && block_size == 0) {
        return EBPF_INVALID_ARGUMENT;
    }

    if (block_count > 0) {
        // Round block_stride up to EBPF_MEMORY_BLOCK_ALIGNMENT so every block
        // pointer returned by the manager is properly aligned.
        result = ebpf_safe_size_t_add(block_size, EBPF_MEMORY_BLOCK_ALIGNMENT - 1, &block_stride);
        if (result != EBPF_SUCCESS) {
            return EBPF_ARITHMETIC_OVERFLOW;
        }
        block_stride &= ~((size_t)(EBPF_MEMORY_BLOCK_ALIGNMENT - 1));

        result = ebpf_safe_size_t_multiply(block_count, block_stride, &raw_allocation_size);
        if (result != EBPF_SUCCESS) {
            return EBPF_ARITHMETIC_OVERFLOW;
        }

        result = ebpf_safe_size_t_multiply(block_count, sizeof(void*), &global_slots_size);
        if (result != EBPF_SUCCESS) {
            return EBPF_ARITHMETIC_OVERFLOW;
        }
    }

    cpu_count = ebpf_get_cpu_count();

    // Step 1: Allocate the context structure.
    mgr = (ebpf_memory_manager_t*)cxplat_allocate(
        CXPLAT_POOL_FLAG_NON_PAGED, sizeof(ebpf_memory_manager_t), EBPF_POOL_TAG_MEMORY_MANAGER);
    if (mgr == NULL) {
        return EBPF_NO_MEMORY;
    }
    memset(mgr, 0, sizeof(*mgr));

    mgr->block_size = block_size;
    mgr->block_stride = block_stride;
    mgr->total_block_count = block_count;
    mgr->cpu_count = cpu_count;

    if (block_count == 0) {
        // No blocks to allocate; still a valid (empty) manager.
        mgr->global_only = true;
        *context = mgr;
        return EBPF_SUCCESS;
    }

    // Decide whether to use per-CPU distribution or global-only mode.
    // If there aren't enough blocks to meaningfully distribute across CPUs,
    // use a single global pool.
    mgr->global_only = (block_count < (uint64_t)cpu_count * EBPF_MEMORY_MIN_BLOCKS_PER_CPU);

    // Step 2: Allocate contiguous raw memory for all N blocks.
    mgr->raw_allocation =
        cxplat_allocate(CXPLAT_POOL_FLAG_NON_PAGED, raw_allocation_size, EBPF_POOL_TAG_MEMORY_MANAGER);
    if (mgr->raw_allocation == NULL) {
        result = EBPF_NO_MEMORY;
        goto Done;
    }

    // Step 3: Allocate global pool slots with capacity = N.
    mgr->global_pool.capacity = block_count;
    mgr->global_pool.count = 0;
    KeInitializeSpinLock(&mgr->global_pool.lock);
    mgr->global_pool.slots =
        (void**)cxplat_allocate(CXPLAT_POOL_FLAG_NON_PAGED, global_slots_size, EBPF_POOL_TAG_MEMORY_MANAGER);
    if (mgr->global_pool.slots == NULL) {
        result = EBPF_NO_MEMORY;
        goto Done;
    }
    memset(mgr->global_pool.slots, 0, global_slots_size);

    if (mgr->global_only) {
        // Global-only mode: all blocks go to the global pool.
        for (i = 0; i < block_count; i++) {
            mgr->global_pool.slots[i] = (uint8_t*)mgr->raw_allocation + (size_t)i * block_stride;
        }
        mgr->global_pool.count = block_count;
        *context = mgr;
        return EBPF_SUCCESS;
    }

    // Per-CPU mode: distribute 80% of blocks across per-CPU stacks and 20% to global pool.
    // Size each per-CPU stack to ~2x its initial share (clamped to block_count) so each CPU
    // starts at ~50% fill (the equilibrium target), giving headroom for both bursts of frees
    // and bursts of allocations before touching the global pool.
    {
        size_t per_cpu_entries_size = 0;
        result = ebpf_safe_size_t_multiply(cpu_count, sizeof(ebpf_memory_per_cpu_entry_t), &per_cpu_entries_size);
        if (result != EBPF_SUCCESS) {
            goto Done;
        }

        // Step 4: Allocate per-CPU entries (cache-line aligned).
        mgr->per_cpu_entries = (ebpf_memory_per_cpu_entry_t*)cxplat_allocate(
            (cxplat_pool_flags_t)(CXPLAT_POOL_FLAG_NON_PAGED | CXPLAT_POOL_FLAG_CACHE_ALIGNED),
            per_cpu_entries_size,
            EBPF_POOL_TAG_MEMORY_MANAGER);
        if (mgr->per_cpu_entries == NULL) {
            result = EBPF_NO_MEMORY;
            goto Done;
        }
        memset(mgr->per_cpu_entries, 0, per_cpu_entries_size);
    }

    // Step 5: Compute initial per-CPU distribution and allocate per-CPU slots arrays.
    {
        uint32_t global_blocks = block_count / 5; // floor(0.20 * N)
        uint32_t per_cpu_blocks = block_count - global_blocks;
        uint32_t blocks_per_cpu = per_cpu_blocks / cpu_count;
        uint32_t remainder = per_cpu_blocks % cpu_count;
        uint32_t max_initial_per_cpu = blocks_per_cpu + (remainder > 0 ? 1 : 0);
        // 2x initial fill (capped at total block_count) provides hysteresis around 50% fill.
        uint32_t per_cpu_capacity = (max_initial_per_cpu <= block_count / 2) ? (max_initial_per_cpu * 2) : block_count;
        if (per_cpu_capacity < 2) {
            per_cpu_capacity = 2;
        }

        size_t per_cpu_slots_size = 0;
        result = ebpf_safe_size_t_multiply(per_cpu_capacity, sizeof(void*), &per_cpu_slots_size);
        if (result != EBPF_SUCCESS) {
            goto Done;
        }

#pragma warning(push)
#pragma warning(disable : 6385) // per_cpu_entries array is properly sized for cpu_count elements.
        for (i = 0; i < cpu_count; i++) {
            KeInitializeSpinLock(&mgr->per_cpu_entries[i].lock);
            mgr->per_cpu_entries[i].capacity = per_cpu_capacity;
            mgr->per_cpu_entries[i].head = 0;
            mgr->per_cpu_entries[i].slots =
                (void**)cxplat_allocate(CXPLAT_POOL_FLAG_NON_PAGED, per_cpu_slots_size, EBPF_POOL_TAG_MEMORY_MANAGER);
            if (mgr->per_cpu_entries[i].slots == NULL) {
                result = EBPF_NO_MEMORY;
                goto Done;
            }
            memset(mgr->per_cpu_entries[i].slots, 0, per_cpu_slots_size);
        }

        // Step 6: Distribute blocks.
        uint32_t block_index = 0;
        for (i = 0; i < cpu_count; i++) {
            uint32_t count_i = blocks_per_cpu + (i < remainder ? 1 : 0);
            if (count_i > mgr->per_cpu_entries[i].capacity) {
                count_i = mgr->per_cpu_entries[i].capacity;
            }
            for (uint32_t j = 0; j < count_i; j++) {
                mgr->per_cpu_entries[i].slots[j] = (uint8_t*)mgr->raw_allocation + (size_t)block_index * block_stride;
                block_index++;
            }
            mgr->per_cpu_entries[i].head = count_i;
        }
#pragma warning(pop)

        // Remaining blocks go to the global pool.
        uint32_t remaining = block_count - block_index;
        for (uint32_t j = 0; j < remaining; j++) {
            mgr->global_pool.slots[j] = (uint8_t*)mgr->raw_allocation + (size_t)block_index * block_stride;
            block_index++;
        }
        mgr->global_pool.count = remaining;
    }

    *context = mgr;
    return EBPF_SUCCESS;

Done:
    if (mgr != NULL) {
        // Clean up partial initialization.
        if (mgr->per_cpu_entries != NULL) {
            for (i = 0; i < cpu_count; i++) {
                if (mgr->per_cpu_entries[i].slots != NULL) {
                    cxplat_free(
                        mgr->per_cpu_entries[i].slots, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
                }
            }
            cxplat_free(
                mgr->per_cpu_entries,
                (cxplat_pool_flags_t)(CXPLAT_POOL_FLAG_NON_PAGED | CXPLAT_POOL_FLAG_CACHE_ALIGNED),
                EBPF_POOL_TAG_MEMORY_MANAGER);
        }
        if (mgr->global_pool.slots != NULL) {
            cxplat_free(mgr->global_pool.slots, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
        }
        if (mgr->raw_allocation != NULL) {
            cxplat_free(mgr->raw_allocation, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
        }
        cxplat_free(mgr, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
    }
    return result;
}

// ──────────────────────────────────────────────────────────────────────
// Allocate / Try Allocate
// ──────────────────────────────────────────────────────────────────────

static _Must_inspect_result_ _Ret_maybenull_ void*
_ebpf_memory_manager_allocate_internal(_Inout_ ebpf_memory_manager_t* context, bool allow_scavenge)
{
    void* block = NULL;

    if (context == NULL || context->total_block_count == 0) {
        return NULL;
    }

    // Global-only mode: just use the global pool with a spin lock.
    if (context->global_only) {
        KIRQL old_irql;
        KeAcquireSpinLock(&context->global_pool.lock, &old_irql);
        if (context->global_pool.count > 0) {
            block = context->global_pool.slots[--context->global_pool.count];
        }
        KeReleaseSpinLock(&context->global_pool.lock, old_irql);
        return block;
    }

    // Per-CPU mode (safe at both PASSIVE_LEVEL and DISPATCH_LEVEL).
    KIRQL old_irql = ebpf_raise_irql_to_dispatch_if_needed();
    uint32_t cpu_id = ebpf_get_current_cpu();
    ebpf_memory_per_cpu_entry_t* entry = &context->per_cpu_entries[cpu_id];

    // Tier 1 (Fast path): pop from this CPU's local LIFO stack (uncontended).
    KeAcquireSpinLockAtDpcLevel(&entry->lock);
    if (entry->head > 0) {
        block = entry->slots[--entry->head];
        KeReleaseSpinLockFromDpcLevel(&entry->lock);
        ebpf_lower_irql_from_dispatch_if_needed(old_irql);
        return block;
    }

    // Tier 2 (Slow path 1): local stack is empty; batch-refill from global pool.
    // Lock ordering: per-CPU lock -> global_pool.lock.
    KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock);
    if (context->global_pool.count > 0) {
        block = context->global_pool.slots[--context->global_pool.count];
        uint32_t target_fill = entry->capacity / 2;
        uint32_t refill = (context->global_pool.count < target_fill) ? context->global_pool.count : target_fill;
        for (uint32_t j = 0; j < refill; j++) {
            entry->slots[entry->head++] = context->global_pool.slots[--context->global_pool.count];
        }
        KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock);
        KeReleaseSpinLockFromDpcLevel(&entry->lock);
        ebpf_lower_irql_from_dispatch_if_needed(old_irql);
        return block;
    }
    KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock);
    KeReleaseSpinLockFromDpcLevel(&entry->lock);

    if (!allow_scavenge) {
        ebpf_lower_irql_from_dispatch_if_needed(old_irql);
        return NULL;
    }

    // Tier 3 (Slow path 2): both local stack and global pool are empty.
    // Perform a direct, non-blocking cross-CPU scavenge without holding entry->lock
    // (preserving the invariant that at most one per-CPU lock is ever held).
    for (uint32_t offset = 1; offset < context->cpu_count; offset++) {
        uint32_t victim_id = (cpu_id + offset) % context->cpu_count;
        ebpf_memory_per_cpu_entry_t* victim = &context->per_cpu_entries[victim_id];

        // Unlocked acquire-read peek avoids acquiring locks on empty CPUs.
        if (ReadAcquire((const volatile LONG*)&victim->head) == 0) {
            continue;
        }

        KeAcquireSpinLockAtDpcLevel(&victim->lock);
        if (victim->head > 0) {
            block = victim->slots[--victim->head];
            // Spill half of victim's remaining blocks to global_pool so subsequent
            // allocations batch-refill from global without scanning CPUs again.
            uint32_t spill = victim->head / 2;
            if (spill > 0) {
                KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock);
                for (uint32_t j = 0; j < spill && context->global_pool.count < context->global_pool.capacity; j++) {
                    context->global_pool.slots[context->global_pool.count++] = victim->slots[--victim->head];
                }
                KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock);
            }
            KeReleaseSpinLockFromDpcLevel(&victim->lock);
            ebpf_lower_irql_from_dispatch_if_needed(old_irql);
            return block;
        }
        KeReleaseSpinLockFromDpcLevel(&victim->lock);
    }

    // Final check of global pool in case another CPU spilled blocks during our scan.
    if (ReadAcquire((const volatile LONG*)&context->global_pool.count) > 0) {
        KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock);
        if (context->global_pool.count > 0) {
            block = context->global_pool.slots[--context->global_pool.count];
        }
        KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock);
    }

    ebpf_lower_irql_from_dispatch_if_needed(old_irql);
    return block;
}

_Must_inspect_result_ _Ret_maybenull_ void*
ebpf_memory_manager_allocate(_Inout_ ebpf_memory_manager_t* context)
{
    return _ebpf_memory_manager_allocate_internal(context, true);
}

_Must_inspect_result_ _Ret_maybenull_ void*
ebpf_memory_manager_try_allocate(_Inout_ ebpf_memory_manager_t* context)
{
    return _ebpf_memory_manager_allocate_internal(context, false);
}

// ──────────────────────────────────────────────────────────────────────
// Free
// ──────────────────────────────────────────────────────────────────────

void
ebpf_memory_manager_free(_Inout_ ebpf_memory_manager_t* context, _Frees_ptr_ void* block)
{
    ebpf_assert(context != NULL);
    ebpf_assert(block != NULL);
    if (context == NULL || block == NULL) {
        return;
    }

    bool owned = ebpf_memory_manager_owns_block(context, block);
    ebpf_assert(owned);
    if (!owned) {
        return;
    }

    // Global-only mode: just push to the global pool with a spin lock.
    if (context->global_only) {
        KIRQL old_irql;
        KeAcquireSpinLock(&context->global_pool.lock, &old_irql);
        ebpf_assert(context->global_pool.count < context->global_pool.capacity);
        if (context->global_pool.count < context->global_pool.capacity) {
            context->global_pool.slots[context->global_pool.count++] = block;
        }
        KeReleaseSpinLock(&context->global_pool.lock, old_irql);
        return;
    }

    // Per-CPU mode (safe at both PASSIVE_LEVEL and DISPATCH_LEVEL).
    KIRQL old_irql = ebpf_raise_irql_to_dispatch_if_needed();
    uint32_t cpu_id = ebpf_get_current_cpu();
    ebpf_memory_per_cpu_entry_t* entry = &context->per_cpu_entries[cpu_id];

    // Fast path: push to this CPU's local LIFO stack (uncontended).
    KeAcquireSpinLockAtDpcLevel(&entry->lock);
    if (entry->head < entry->capacity) {
        entry->slots[entry->head++] = block;
        KeReleaseSpinLockFromDpcLevel(&entry->lock);
        ebpf_lower_irql_from_dispatch_if_needed(old_irql);
        return;
    }

    // Slow path: per-CPU stack is full — push this block and batch-drain half
    // of the stack down to target_fill into the global pool.
    // Lock ordering: per-CPU lock -> global_pool.lock.
    uint32_t target_fill = entry->capacity / 2;
    uint32_t drain_count = entry->head - target_fill;

    KeAcquireSpinLockAtDpcLevel(&context->global_pool.lock);
    ebpf_assert(context->global_pool.count < context->global_pool.capacity);
    if (context->global_pool.count < context->global_pool.capacity) {
        context->global_pool.slots[context->global_pool.count++] = block;
    }
    for (uint32_t j = 0; j < drain_count; j++) {
        ebpf_assert(context->global_pool.count < context->global_pool.capacity);
        if (context->global_pool.count >= context->global_pool.capacity) {
            break;
        }
        context->global_pool.slots[context->global_pool.count++] = entry->slots[--entry->head];
    }
    KeReleaseSpinLockFromDpcLevel(&context->global_pool.lock);
    KeReleaseSpinLockFromDpcLevel(&entry->lock);
    ebpf_lower_irql_from_dispatch_if_needed(old_irql);
}

// ──────────────────────────────────────────────────────────────────────
// Uninitialize
// ──────────────────────────────────────────────────────────────────────

void
ebpf_memory_manager_uninitialize(_Frees_ptr_ ebpf_memory_manager_t* context)
{
    uint32_t i;

    if (context == NULL) {
        return;
    }

    // Verify all blocks have been returned.
#pragma warning(push)
#pragma warning(disable : 6001) // context is fully initialized by ebpf_memory_manager_initialize.
    if (context->total_block_count > 0) {
        uint32_t total_returned = context->global_pool.count;
        if (!context->global_only) {
            for (i = 0; i < context->cpu_count; i++) {
                total_returned += context->per_cpu_entries[i].head;
            }
        }
        ebpf_assert(total_returned == context->total_block_count);
    }

    // Free per-CPU slots arrays.
    if (context->per_cpu_entries != NULL) {
        for (i = 0; i < context->cpu_count; i++) {
            if (context->per_cpu_entries[i].slots != NULL) {
                cxplat_free(
                    context->per_cpu_entries[i].slots, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
            }
        }
#pragma warning(pop)
        cxplat_free(
            context->per_cpu_entries,
            (cxplat_pool_flags_t)(CXPLAT_POOL_FLAG_NON_PAGED | CXPLAT_POOL_FLAG_CACHE_ALIGNED),
            EBPF_POOL_TAG_MEMORY_MANAGER);
    }

    // Free global pool slots.
    if (context->global_pool.slots != NULL) {
        cxplat_free(context->global_pool.slots, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
    }

    // Free the contiguous raw allocation (single free for all blocks).
    if (context->raw_allocation != NULL) {
        cxplat_free(context->raw_allocation, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
    }

    // Free the context itself.
    cxplat_free(context, CXPLAT_POOL_FLAG_NON_PAGED, EBPF_POOL_TAG_MEMORY_MANAGER);
}
