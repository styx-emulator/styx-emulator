// SPDX-License-Identifier: BSD-2-Clause
//! These test backend specific save/restore paths.
use super::super::*;
use gdbstub::target::ext::base::multithread::MultiThreadBase;
use styx_core::arch::aarch64::Aarch64Register;
use styx_core::arch::hexagon::{
    gdb_targets::HexagonCpuTargetDescription,
    HexagonRegister::{P0, R0},
    HexagonVariants,
};
use styx_core::cpu::HexagonPcodeBackend;

/// Tests a save and restore with the hexagon backend.
///
/// In issue #170, loading an ELF with a malloc symbol lets hexagon-lldb call
/// the guest allocator during `p $r0`. It saves and restores the whole
/// register file around that call.
///
/// This test does the save and restore of the register file which failed before.
#[test]
fn hexagon_pcode_round_trips_core_registers() {
    let mut cpu = HexagonPcodeBackend::new_engine(
        Arch::Hexagon,
        HexagonVariants::QDSP6V62,
        ArchEndian::LittleEndian,
    );
    cpu.write_register(R0, 42u32).unwrap();
    cpu.write_register(P0, 0x7fu8).unwrap();
    let mut vcpus = [VcpuCore {
        cpu: Box::new(cpu),
        ..VcpuCore::dummy()
    }];
    let mut core = ProcessorCore::dummy();
    let mut plugins = Plugins::default();
    let mut target = TargetImpl::<HexagonCpuTargetDescription>::new(
        PerVcpuSlice::new_mut(&mut vcpus).unwrap(),
        &mut core,
        &mut plugins,
        GDBOptions::default(),
    );

    let tid = index_to_tid(0);
    let mut saved = Default::default();
    // This is the gdbstub call that saves the registers.
    assert!(target.read_registers(&mut saved, tid).is_ok());
    // Update R0 and P0, one word and one byte sized.
    target.vcpus[0].cpu.write_register(R0, 0u32).unwrap();
    target.vcpus[0].cpu.write_register(P0, 0u8).unwrap();
    // this is where lldb would call malloc, etc.

    // This is the gdbstub call that restores the registers.
    assert!(target.write_registers(&saved, tid).is_ok());
    // Assert these two were restored correctly.
    assert_eq!(target.vcpus[0].cpu.read_register::<u8>(P0).unwrap(), 0x7f);
    assert_eq!(target.vcpus[0].cpu.read_register::<u32>(R0).unwrap(), 42);
}

/// Test a aarch64 pc above 4GiB
#[test]
fn aarch64_restores_full_width_program_counter() {
    use gdbstub::target::ext::base::single_register_access::SingleRegisterAccess;
    use styx_core::arch::aarch64::{gdb_targets::Aarch64CoreDescription, Aarch64Variants};
    use styx_core::cpu::PcodeBackend;

    let large_pc_val = 0x0000_8000_1234_0000u64;

    // gdbstub taget setup
    let mut cpu = PcodeBackend::new_engine(
        Arch::Aarch64,
        Aarch64Variants::Generic,
        ArchEndian::LittleEndian,
    );
    cpu.set_pc(large_pc_val).unwrap();
    let mut vcpus = [VcpuCore {
        cpu: Box::new(cpu),
        ..VcpuCore::dummy()
    }];
    let mut core = ProcessorCore::dummy();
    let mut plugins = Plugins::default();
    let mut target = TargetImpl::<Aarch64CoreDescription>::new(
        PerVcpuSlice::new_mut(&mut vcpus).unwrap(),
        &mut core,
        &mut plugins,
        GDBOptions::default(),
    );

    let tid = index_to_tid(0);
    let pc_reg = Aarch64Register::PC.register().variant().into();
    let mut saved = [0; 8];
    assert!(matches!(
        target.read_register(tid, pc_reg, &mut saved),
        // 8 bytes read
        Ok(8)
    ));
    assert_eq!(u64::from_le_bytes(saved), large_pc_val);
    target.vcpus[0].cpu.set_pc(0).unwrap();
    assert!(target.write_register(tid, pc_reg, &saved).is_ok());
    assert_eq!(target.vcpus[0].cpu.pc().unwrap(), large_pc_val);
}
