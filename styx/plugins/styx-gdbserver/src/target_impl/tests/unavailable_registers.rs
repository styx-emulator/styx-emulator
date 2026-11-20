// SPDX-License-Identifier: BSD-2-Clause
use super::super::*;
use super::RegisterCpu;
use gdbstub::target::ext::base::multithread::MultiThreadBase;
use styx_core::arch::RegisterValue;

/// Unavailable registers should return a NonFatal error.
#[test]
fn bulk_register_access_reports_unavailable_registers() {
    use styx_core::arch::arm::{
        gdb_targets::ArmMProfileDescription, variants::ArmCortexM3, ArmRegister,
    };

    let mut vcpus = [VcpuCore {
        cpu: Box::new(RegisterCpu {
            arch: &ArmCortexM3 {},
            endian: ArchEndian::LittleEndian,
            values: BTreeMap::from([(ArmRegister::R0.into(), RegisterValue::u32(42))]),
        }),
        ..VcpuCore::dummy()
    }];
    let mut core = ProcessorCore::dummy();
    let mut plugins = Plugins::default();
    let mut target = TargetImpl::<ArmMProfileDescription>::new(
        PerVcpuSlice::new_mut(&mut vcpus).unwrap(),
        &mut core,
        &mut plugins,
        GDBOptions::default(),
    );
    let tid = index_to_tid(0);
    let mut snapshot = Default::default();
    assert!(matches!(
        target.read_registers(&mut snapshot, tid),
        Err(TargetError::NonFatal)
    ));

    // Writes a zero'd snapshot, this shouldn't overwrite r0 since there are unavilable registers.
    assert!(matches!(
        target.write_registers(&Default::default(), tid),
        Err(TargetError::NonFatal)
    ));
    assert_eq!(
        target.vcpus[0]
            .cpu
            .read_register::<u32>(ArmRegister::R0)
            .unwrap(),
        42
    );
}
