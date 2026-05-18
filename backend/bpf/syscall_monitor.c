//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <linux/version.h>

#define TASK_COMM_LEN 16
#define MAX_ARG_LEN 256
#define MAX_ARGS 20
#define PERF_BUFFER_SIZE (1 << 20)

struct event {
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 gid;
    char comm[TASK_COMM_LEN];
    int syscall_nr;
    u64 timestamp;
    char argv[MAX_ARGS][MAX_ARG_LEN];
    int argc;
    bool blocked;
};

struct policy_key {
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
    __uint(max_entries, 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct policy_key);
    __type(value, bool);
} block_policies SEC(".maps");

static __always_inline u32 get_ppid(struct task_struct *task) {
    u32 ppid = 0;
    
    if (bpf_core_field_exists(task->real_parent)) {
        struct task_struct *parent = NULL;
        bpf_probe_read(&parent, sizeof(parent), &task->real_parent);
        if (parent) {
            bpf_probe_read(&ppid, sizeof(ppid), &parent->pid);
        }
    } else if (bpf_core_field_exists(task->parent)) {
        struct task_struct *parent = NULL;
        bpf_probe_read(&parent, sizeof(parent), &task->parent);
        if (parent) {
            bpf_probe_read(&ppid, sizeof(ppid), &parent->pid);
        }
    }
    
    return ppid;
}

static __always_inline bool is_blocked(const char *cmd) {
    struct policy_key key = {};
    bool *blocked;
    
    __builtin_memcpy(&key.comm, cmd, TASK_COMM_LEN);
    blocked = bpf_map_lookup_elem(&block_policies, &key);
    
    return blocked && *blocked;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint_sys_enter_execve(struct trace_event_raw_sys_enter *ctx) {
    struct event e = {};
    struct task_struct *task;
    
    task = (struct task_struct *)bpf_get_current_task();
    
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.ppid = get_ppid(task);
    e.uid = bpf_get_current_uid_gid() >> 32;
    e.gid = bpf_get_current_uid_gid();
    e.syscall_nr = 59;
    e.timestamp = bpf_ktime_get_ns();
    e.blocked = false;
    e.argc = 0;
    
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    
    const char *const *argv = (const char *const *)ctx->args[1];
    const char *arg0 = NULL;
    
    #pragma unroll
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *arg;
        bpf_probe_read(&arg, sizeof(arg), &argv[i]);
        if (!arg) break;
        
        long ret = bpf_probe_read_user_str(&e.argv[i], MAX_ARG_LEN, arg);
        if (ret <= 0) break;
        
        e.argc++;
        
        if (i == 0) {
            arg0 = e.argv[i];
        }
    }
    
    if (arg0 && is_blocked(arg0)) {
        e.blocked = true;
    }
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e));
    
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int tracepoint_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx) {
    struct event e = {};
    struct task_struct *task;
    
    task = (struct task_struct *)bpf_get_current_task();
    
    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.ppid = get_ppid(task);
    e.uid = bpf_get_current_uid_gid() >> 32;
    e.gid = bpf_get_current_uid_gid();
    e.syscall_nr = 101;
    e.timestamp = bpf_ktime_get_ns();
    e.blocked = false;
    e.argc = 0;
    
    bpf_get_current_comm(&e.comm, sizeof(e.comm));
    
    long request = ctx->args[0];
    if (request == 0 || request == 1 || request == 2 || request == 3) {
        __builtin_snprintf(e.argv[0], MAX_ARG_LEN, "PTRACE_ATTACH");
        e.argc = 1;
    }
    
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e));
    
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
