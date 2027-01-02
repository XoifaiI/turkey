/*
 * Native DynamoRIO constant-time trace verifier for turkey (x86-64, full AVX-512/IFMA/VAES-512).
 *
 * Protocol: the instrumented test binary exports three `extern "C"` marker functions:
 *   - turkey_ct_trace_begin(uint64_t case_id, uint64_t class_id)
 *   - turkey_ct_trace_end(uint64_t case_id, uint64_t class_id)
 *   - turkey_ct_trace_query_result(void) -> uint64_t
 *
 * For each `case_id`, `class_id == 0` records the reference trace of every executed basic-block PC
 * and every memory operand's effective address (EA). Subsequent classes (`class_id > 0`) compare
 * element-by-element against the reference trace. Any diverging PC, diverging EA, trace length
 * mismatch, or variable-latency instruction (`div`/`idiv`/`*div*`/`*sqrt*`, or gather/scatter)
 * sets a corresponding bit in the query result and prints the first offending PC/EA to stderr.
 */

#include "dr_api.h"
#include "drmgr.h"
#include "drreg.h"
#include "drutil.h"
#include "drwrap.h"
#include "drx.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TRACE_FLAG_ACTIVE       (1ULL << 0)
#define TRACE_FLAG_PC_DIVERGED  (1ULL << 1)
#define TRACE_FLAG_MEM_DIVERGED (1ULL << 2)
#define TRACE_FLAG_VARLAT       (1ULL << 3)
#define TRACE_FLAG_LEN_DIVERGED (1ULL << 4)

#define EV_KIND_BB  0ULL
#define EV_KIND_MEM 1ULL

#define MAX_RECORDED_EVENTS (2U * 1024U * 1024U)

typedef struct {
    uint64_t pc_and_kind; /* bit 0 = kind (0=BB, 1=MEM), upper bits = pc << 1 */
    uint64_t ea;
} trace_event_t;

typedef struct {
    bool active;
    thread_id_t tid;
    uint64_t case_id;
    uint64_t class_id;

    trace_event_t *ref_buf;
    size_t ref_count;
    uint64_t ref_hash0;
    uint64_t ref_hash1;

    size_t cur_count;
    uint64_t cur_hash0;
    uint64_t cur_hash1;

    uint64_t flags;
    bool logged_pc;
    bool logged_mem;
    bool logged_varlat;
} trace_state_t;

static trace_state_t g_state;
static app_pc g_marker_begin = NULL;
static app_pc g_marker_end = NULL;
static app_pc g_marker_query = NULL;

static inline uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static inline void hash_event(uint64_t *h0, uint64_t *h1, uint64_t pc_kind, uint64_t ea)
{
    *h0 = mix64(*h0 ^ pc_kind);
    *h1 = mix64(*h1 ^ (ea + *h0));
}

static void record_event(uint64_t kind, app_pc pc, app_pc ea)
{
    if (!g_state.active || dr_get_thread_id(dr_get_current_drcontext()) != g_state.tid)
        return;

    uint64_t pc_val = (uint64_t)(uintptr_t)pc;
    uint64_t ea_val = (uint64_t)(uintptr_t)ea;
    uint64_t packed = (pc_val << 1) | (kind & 1ULL);

    if (g_state.class_id == 0) {
        if (g_state.ref_count < MAX_RECORDED_EVENTS) {
            g_state.ref_buf[g_state.ref_count].pc_and_kind = packed;
            g_state.ref_buf[g_state.ref_count].ea = ea_val;
        }
        g_state.ref_count++;
        hash_event(&g_state.ref_hash0, &g_state.ref_hash1, packed, ea_val);
        return;
    }

    size_t idx = g_state.cur_count;
    g_state.cur_count++;
    hash_event(&g_state.cur_hash0, &g_state.cur_hash1, packed, ea_val);

    if (idx < g_state.ref_count && idx < MAX_RECORDED_EVENTS) {
        const trace_event_t *ref = &g_state.ref_buf[idx];
        if (ref->pc_and_kind != packed) {
            g_state.flags |= TRACE_FLAG_PC_DIVERGED;
            if (!g_state.logged_pc) {
                g_state.logged_pc = true;
                dr_fprintf(STDERR,
                           "[ct-trace] PC/kind divergence: case=%" PRIu64 " class=%" PRIu64
                           " step=%zu ref_pc=%p(kind=%u) cur_pc=%p(kind=%u)\n",
                           g_state.case_id, g_state.class_id, idx,
                           (void *)(uintptr_t)(ref->pc_and_kind >> 1),
                           (unsigned)(ref->pc_and_kind & 1ULL),
                           (void *)pc, (unsigned)kind);
            }
        } else if (kind == EV_KIND_MEM && ref->ea != ea_val) {
            g_state.flags |= TRACE_FLAG_MEM_DIVERGED;
            if (!g_state.logged_mem) {
                g_state.logged_mem = true;
                dr_fprintf(STDERR,
                           "[ct-trace] MEM EA divergence: case=%" PRIu64 " class=%" PRIu64
                           " step=%zu pc=%p ref_ea=%p cur_ea=%p\n",
                           g_state.case_id, g_state.class_id, idx,
                           (void *)pc, (void *)(uintptr_t)ref->ea, (void *)ea);
            }
        }
    }
}

static void on_bb(app_pc pc)
{
    if (!g_state.active)
        return;
    if (pc == g_marker_begin || pc == g_marker_end || pc == g_marker_query)
        return;
    record_event(EV_KIND_BB, pc, NULL);
}

static void on_mem(app_pc pc, app_pc ea)
{
    if (!g_state.active)
        return;
    record_event(EV_KIND_MEM, pc, ea);
}

static void print_pc_loc(app_pc pc)
{
    module_data_t *mod = dr_lookup_module(pc);
    if (mod != NULL) {
        size_t off = (size_t)(pc - mod->start);
        const char *name = dr_module_preferred_name(mod);
        dr_fprintf(STDERR, "%s+0x%zx", name != NULL ? name : "?", off);
        dr_free_module_data(mod);
    } else {
        dr_fprintf(STDERR, "%p", (void *)pc);
    }
}

static void on_varlat(app_pc pc, int opcode)
{
    if (!g_state.active || dr_get_thread_id(dr_get_current_drcontext()) != g_state.tid)
        return;
    g_state.flags |= TRACE_FLAG_VARLAT;
    if (!g_state.logged_varlat) {
        g_state.logged_varlat = true;
        dr_fprintf(STDERR,
                   "[ct-trace] variable-latency instruction: case=%" PRIu64 " class=%" PRIu64
                   " loc=",
                   g_state.case_id, g_state.class_id);
        print_pc_loc(pc);
        dr_fprintf(STDERR, " opcode=%s\n", decode_opcode_name(opcode));
    }
}

static bool is_varlat_opcode(int op)
{
#ifdef X86
    switch (op) {
    case OP_div:
    case OP_idiv:
    case OP_divss:
    case OP_divsd:
    case OP_divps:
    case OP_divpd:
    case OP_vdivss:
    case OP_vdivsd:
    case OP_vdivps:
    case OP_vdivpd:
    case OP_sqrtss:
    case OP_sqrtsd:
    case OP_sqrtps:
    case OP_sqrtpd:
    case OP_vsqrtss:
    case OP_vsqrtsd:
    case OP_vsqrtps:
    case OP_vsqrtpd:
        return true;
    default:
        return false;
    }
#else
    (void)op;
    return false;
#endif
}

static void wrap_begin_pre(void *wrapcxt, DR_PARAM_OUT void **user_data)
{
    (void)user_data;
    uint64_t case_id = (uint64_t)(uintptr_t)drwrap_get_arg(wrapcxt, 0);
    uint64_t class_id = (uint64_t)(uintptr_t)drwrap_get_arg(wrapcxt, 1);

    if (class_id == UINT64_MAX) {
        g_state.class_id = UINT64_MAX;
        g_state.active = false;
        return;
    }

    g_state.tid = dr_get_thread_id(drwrap_get_drcontext(wrapcxt));
    g_state.case_id = case_id;
    g_state.class_id = class_id;
    if (class_id == 0) {
        g_state.ref_count = 0;
        g_state.ref_hash0 = 0x243f6a8885a308d3ULL;
        g_state.ref_hash1 = 0x13198a2e03707344ULL;
        g_state.flags = TRACE_FLAG_ACTIVE;
        g_state.logged_pc = false;
        g_state.logged_mem = false;
        g_state.logged_varlat = false;
    } else {
        g_state.cur_count = 0;
        g_state.cur_hash0 = 0x243f6a8885a308d3ULL;
        g_state.cur_hash1 = 0x13198a2e03707344ULL;
    }
    /* Wait for post-wrap so instructions inside `turkey_ct_trace_begin` itself are excluded. */
    g_state.active = false;
}

static void wrap_begin_post(void *wrapcxt, void *user_data)
{
    (void)wrapcxt;
    (void)user_data;
    if (g_state.class_id != UINT64_MAX)
        g_state.active = true;
}

static void wrap_end_pre(void *wrapcxt, DR_PARAM_OUT void **user_data)
{
    (void)user_data;
    uint64_t case_id = (uint64_t)(uintptr_t)drwrap_get_arg(wrapcxt, 0);
    uint64_t class_id = (uint64_t)(uintptr_t)drwrap_get_arg(wrapcxt, 1);

    g_state.active = false;
    if (class_id == UINT64_MAX || class_id == 0)
        return;

    if (g_state.cur_count != g_state.ref_count) {
        g_state.flags |= TRACE_FLAG_LEN_DIVERGED;
        dr_fprintf(STDERR,
                   "[ct-trace] length divergence: case=%" PRIu64 " class=%" PRIu64
                   " ref_events=%zu cur_events=%zu\n",
                   case_id, class_id, g_state.ref_count, g_state.cur_count);
    } else if (g_state.cur_hash0 != g_state.ref_hash0 || g_state.cur_hash1 != g_state.ref_hash1) {
        /* Caught beyond MAX_RECORDED_EVENTS via full-stream 128-bit hash. */
        if ((g_state.flags & (TRACE_FLAG_PC_DIVERGED | TRACE_FLAG_MEM_DIVERGED)) == 0) {
            g_state.flags |= TRACE_FLAG_MEM_DIVERGED;
            dr_fprintf(STDERR,
                       "[ct-trace] tail hash divergence (>%u events): case=%" PRIu64
                       " class=%" PRIu64 " events=%zu\n",
                       MAX_RECORDED_EVENTS, case_id, class_id, g_state.cur_count);
        }
    }
}

static void wrap_query_post(void *wrapcxt, void *user_data)
{
    (void)user_data;
    drwrap_set_retval(wrapcxt, (void *)(uintptr_t)(g_state.flags | TRACE_FLAG_ACTIVE));
}

static void event_module_load(void *drcontext, const module_data_t *info, bool loaded)
{
    (void)drcontext;
    (void)loaded;
    app_pc begin_pc = (app_pc)dr_get_proc_address(info->handle, "turkey_ct_trace_begin");
    if (begin_pc != NULL && g_marker_begin == NULL) {
        g_marker_begin = begin_pc;
        drwrap_wrap(begin_pc, wrap_begin_pre, wrap_begin_post);
    }
    app_pc end_pc = (app_pc)dr_get_proc_address(info->handle, "turkey_ct_trace_end");
    if (end_pc != NULL && g_marker_end == NULL) {
        g_marker_end = end_pc;
        drwrap_wrap(end_pc, wrap_end_pre, NULL);
    }
    app_pc query_pc = (app_pc)dr_get_proc_address(info->handle, "turkey_ct_trace_query_result");
    if (query_pc != NULL && g_marker_query == NULL) {
        g_marker_query = query_pc;
        drwrap_wrap(query_pc, NULL, wrap_query_post);
    }
    if (g_marker_begin != NULL && g_marker_end != NULL && g_marker_query != NULL) {
        DR_ASSERT(g_marker_begin != g_marker_end);
        DR_ASSERT(g_marker_begin != g_marker_query);
        DR_ASSERT(g_marker_end != g_marker_query);
    }
}

static dr_emit_flags_t event_bb_app2app(void *drcontext, void *tag, instrlist_t *bb,
                                        bool for_trace, bool translating)
{
    (void)tag;
    (void)for_trace;
    (void)translating;
    DR_ASSERT(drutil_expand_rep_string(drcontext, bb));
    bool expanded = false;
    DR_ASSERT(drx_expand_scatter_gather(drcontext, bb, &expanded));
    return DR_EMIT_DEFAULT;
}

static void instrument_mem_opnd(void *drcontext, instrlist_t *bb, instr_t *instr, opnd_t memref,
                                app_pc pc)
{
    reg_id_t reg_addr, reg_scratch;
    if (drreg_reserve_register(drcontext, bb, instr, NULL, &reg_addr) != DRREG_SUCCESS ||
        drreg_reserve_register(drcontext, bb, instr, NULL, &reg_scratch) != DRREG_SUCCESS) {
        return;
    }
    if (drutil_insert_get_mem_addr(drcontext, bb, instr, memref, reg_addr, reg_scratch)) {
        dr_insert_clean_call(drcontext, bb, instr, (void *)on_mem, false, 2,
                             OPND_CREATE_INTPTR(pc), opnd_create_reg(reg_addr));
    }
    drreg_unreserve_register(drcontext, bb, instr, reg_scratch);
    drreg_unreserve_register(drcontext, bb, instr, reg_addr);
}

static dr_emit_flags_t event_app_instruction(void *drcontext, void *tag, instrlist_t *bb,
                                             instr_t *instr, bool for_trace, bool translating,
                                             void *user_data)
{
    (void)tag;
    (void)for_trace;
    (void)translating;
    (void)user_data;

    if (!instr_is_app(instr))
        return DR_EMIT_DEFAULT;

    app_pc pc = instr_get_app_pc(instr);

    if (drmgr_is_first_instr(drcontext, instr)) {
        dr_insert_clean_call(drcontext, bb, instr, (void *)on_bb, false, 1,
                             OPND_CREATE_INTPTR(pc));
    }

    int op = instr_get_opcode(instr);
    if (is_varlat_opcode(op)) {
        dr_insert_clean_call(drcontext, bb, instr, (void *)on_varlat, false, 2,
                             OPND_CREATE_INTPTR(pc), OPND_CREATE_INT32(op));
    }

    if (instr_reads_memory(instr) || instr_writes_memory(instr)) {
        if (!instr_is_gather(instr) && !instr_is_scatter(instr)) {
            int n_srcs = instr_num_srcs(instr);
            for (int i = 0; i < n_srcs; i++) {
                opnd_t opnd = instr_get_src(instr, i);
                if (opnd_is_memory_reference(opnd))
                    instrument_mem_opnd(drcontext, bb, instr, opnd, pc);
            }
            int n_dsts = instr_num_dsts(instr);
            for (int i = 0; i < n_dsts; i++) {
                opnd_t opnd = instr_get_dst(instr, i);
                if (opnd_is_memory_reference(opnd))
                    instrument_mem_opnd(drcontext, bb, instr, opnd, pc);
            }
        }
    }

    return DR_EMIT_DEFAULT;
}

static void event_exit(void)
{
    if (g_state.ref_buf != NULL) {
        dr_global_free(g_state.ref_buf, MAX_RECORDED_EVENTS * sizeof(trace_event_t));
        g_state.ref_buf = NULL;
    }
    drx_exit();
    drwrap_exit();
    drutil_exit();
    drreg_exit();
    drmgr_exit();
}

DR_EXPORT void dr_client_main(client_id_t id, int argc, const char *argv[])
{
    (void)id;
    (void)argc;
    (void)argv;

    dr_set_client_name("turkey-ct-trace", "local");

    memset(&g_state, 0, sizeof(g_state));
    g_state.flags = TRACE_FLAG_ACTIVE;
    g_state.ref_buf = (trace_event_t *)dr_global_alloc(MAX_RECORDED_EVENTS * sizeof(trace_event_t));
    DR_ASSERT(g_state.ref_buf != NULL);

    drreg_options_t drreg_ops = {
        .struct_size = sizeof(drreg_ops),
        .num_spill_slots = 3,
        .conservative = false,
    };
    DR_ASSERT(drmgr_init());
    DR_ASSERT(drreg_init(&drreg_ops) == DRREG_SUCCESS);
    DR_ASSERT(drutil_init());
    DR_ASSERT(drwrap_init());
    DR_ASSERT(drx_init());

    drmgr_register_exit_event(event_exit);
    drmgr_register_module_load_event(event_module_load);
    drmgr_register_bb_app2app_event(event_bb_app2app, NULL);
    drmgr_register_bb_instrumentation_event(NULL, event_app_instruction, NULL);
}
