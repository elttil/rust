use crate::spec::crt_objects;
use crate::spec::{Cc, LinkerFlavor, Lld, Os, RelocModel, StackProbeType, TargetOptions};

pub(crate) fn opts() -> TargetOptions {
    TargetOptions {
        os: Os::Salsola,
        linker: Some("rust-lld".into()),
        linker_flavor: LinkerFlavor::Gnu(Cc::No, Lld::Yes),
        stack_probes: StackProbeType::Inline,
        relocation_model: RelocModel::Static,
        // No threads yet - lets std use the simple global-static TLS/sync
        // implementations instead of real OS thread primitives.
        singlethread: true,
        // Following two only if using external CRT to provide _start
        pre_link_objects: crt_objects::pre_salsola(),
        post_link_objects: crt_objects::post_salsola(),
        ..Default::default()
    }
}
