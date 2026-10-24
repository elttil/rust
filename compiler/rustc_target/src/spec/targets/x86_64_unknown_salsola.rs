use crate::spec::{Arch, PanicStrategy, Target, TargetMetadata, base};

pub(crate) fn target() -> Target {
    let mut base = base::salsola::opts();
    base.cpu = "x86-64".into();
    base.disable_redzone = true;
    base.panic_strategy = PanicStrategy::Abort;
    // switch_to_task() (kernel/arch/amd64/task_switch.s) only saves/
    // restores the plain GPRs (rbx/rbp/r12-r15) across a task switch -
    // no FPU/SSE state at all, same as the kernel's own build. The C
    // side learned this the hard way (see meta/make_env's own
    // -mgeneral-regs-only comment: ahcid's ncq_slots[tag] getting
    // silently scrambled by an unrelated process's XMM usage, from an
    // ordinary GCC-vectorized struct copy) - this target needs the
    // identical restriction, or LLVM is just as free to lower a plain
    // struct copy to a movups and hand the next scheduled task
    // whatever XMM garbage was left over from someone else's.
    // +soft-float alongside -sse/-mmx because the x86-64 SysV ABI
    // otherwise requires XMM0/XMM1 for float args/returns regardless -
    // disabling the instruction set without also switching the ABI off
    // hard-float would leave nothing to satisfy that calling
    // convention.
    base.features = "-mmx,-sse,+soft-float".into();

    Target {
        llvm_target: "x86_64-unknown-none".into(),
        pointer_width: 64,
        data_layout:
            "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128".into(),
        arch: Arch::X86_64,
        options: base,
        metadata: TargetMetadata { description: None, tier: None, host_tools: None, std: None },
    }
}
