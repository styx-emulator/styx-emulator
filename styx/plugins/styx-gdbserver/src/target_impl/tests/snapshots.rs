// SPDX-License-Identifier: BSD-2-Clause
//! These test snapshotting with each gdb spec.
use super::super::*;
use super::RegisterCpu;
use gdbstub::arch::{RegId, Registers};
use gdbstub::target::ext::base::multithread::MultiThreadBase;
use styx_core::arch::RegisterValue;

fn check_snapshot<A>(arch: &'static dyn ArchitectureDef, endian: ArchEndian)
where
    A: gdbstub::arch::Arch,
    A::Registers: GdbRegistersHelper,
    A::RegId: crate::GdbArchIdSupportTrait,
{
    let (first, _) = A::RegId::from_raw_id(0).unwrap();
    let first = first.into();
    let layout = A::Registers::default();
    let mut values: BTreeMap<_, _> = layout
        .register_bytes()
        .map(|(reg, _)| (reg.variant(), reg.register_value_enum()))
        .collect();
    let (sample, bytes): (RegisterValue, &[u8]) = match values[&first] {
        RegisterValue::u16(_) => (RegisterValue::u16(0x1234), &[0x34, 0x12]),
        RegisterValue::u20(_) => (
            RegisterValue::u20(styx_core::arch::u20::new(0x12345)),
            &[0x45, 0x23, 1],
        ),
        RegisterValue::u32(_) => (RegisterValue::u32(0x1234_5678), &[0x78, 0x56, 0x34, 0x12]),
        RegisterValue::u64(_) => (
            RegisterValue::u64(0x1234_5678_9abc_def0),
            &[0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12],
        ),
        value => panic!("unexpected first register type {value:?}"),
    };
    // Fill every mapped numeric register with a value spanning its width.
    let mut seen = std::collections::BTreeSet::new();
    let samples: Vec<_> = layout
        .register_bytes()
        .enumerate()
        .filter_map(|(index, (reg, _))| {
            let reg = reg.variant();
            if !seen.insert(reg) {
                return None;
            }
            let zero = *values.get(&reg)?;
            let bits = u128::MAX >> (128 - zero.to_bit_size());
            let value = zero.from_unsigned(bits ^ (index as u128 & 0x7f))?;
            values.insert(reg, value);
            Some((reg, value, zero))
        })
        .collect();
    values.insert(first, sample);
    let mut vcpus = [VcpuCore {
        cpu: Box::new(RegisterCpu {
            arch,
            endian,
            values,
        }),
        ..VcpuCore::dummy()
    }];
    let mut core = ProcessorCore::dummy();
    let mut plugins = Plugins::default();
    let mut target = TargetImpl::<A>::new(
        PerVcpuSlice::new_mut(&mut vcpus).unwrap(),
        &mut core,
        &mut plugins,
        GDBOptions::default(),
    );

    let tid = index_to_tid(0);
    let mut snapshot = A::Registers::default();
    assert!(target.read_registers(&mut snapshot, tid).is_ok());
    let mut wire = Vec::new();
    snapshot.gdb_serialize(|byte| wire.push(byte.unwrap()));
    let mut expected = bytes.to_vec();
    if endian.is_big() {
        expected.reverse();
    }
    assert_eq!(&wire[..bytes.len()], expected);

    let mut restored = A::Registers::default();
    assert!(restored.gdb_deserialize(&wire[..wire.len() - 1]).is_err());
    restored.gdb_deserialize(&wire).unwrap();
    for &(reg, _, zero) in &samples {
        target.vcpus[0].cpu.write_register_raw(reg, zero).unwrap();
    }
    assert!(target.write_registers(&restored, tid).is_ok());
    for (reg, expected, _) in samples {
        let expected = if reg == first { sample } else { expected };
        let actual = target.vcpus[0].cpu.read_register_raw(reg).unwrap();
        assert_eq!(actual.to_bit_size(), expected.to_bit_size(), "{reg}");
        assert_eq!(actual.to_unsigned(), expected.to_unsigned(), "{reg}");
    }
}

macro_rules! snapshot_tests {
    ($arch:ident, $endian:ident, $($test:ident: $description:ident, $variant:ident);+ $(;)?) => {
        $(
            #[test]
            fn $test() {
                use styx_core::arch::$arch::{gdb_targets::$description, variants::$variant};
                check_snapshot::<$description>(&$variant {}, ArchEndian::$endian);
            }
        )+
    };
}

snapshot_tests!(aarch64, LittleEndian, register_round_trip_aarch64: Aarch64CoreDescription, Generic);
snapshot_tests!(arm, LittleEndian,
    register_round_trip_arm_core: ArmCoreDescription, ArmCortexA9;
    register_round_trip_arm_m: ArmMProfileDescription, ArmCortexM3;
    register_round_trip_arm_v7em: Armv7emDescription, ArmCortexM4;
);
snapshot_tests!(blackfin, LittleEndian, register_round_trip_blackfin: BlackfinDescription, Bf533);
snapshot_tests!(hexagon, LittleEndian,
    register_round_trip_hexagon_core: HexagonCpuTargetDescription, QDSP6V5;
    register_round_trip_hexagon_hvx: HexagonHvxCpuTargetDescription, QDSP6V62;
);
snapshot_tests!(mips32, BigEndian, register_round_trip_mips32_big_endian: Mips32CpuTargetDescription, Mips324kp);
snapshot_tests!(mips64, BigEndian,
    register_round_trip_mips64: Mips64CpuTargetDescription, Mips645kc;
    register_round_trip_mips64_cavium: Mips64CaviumTargetDescription, Mips64Cn5520;
);
snapshot_tests!(msp430, LittleEndian,
    register_round_trip_msp430: Msp430CpuTargetDescription, Msp430x31x;
    register_round_trip_msp430x: Msp430XCpuTargetDescription, Msp430F247x;
);
snapshot_tests!(ppc32, BigEndian,
    register_round_trip_ppc4xx: Ppc4xxTargetDescription, Ppc405;
    register_round_trip_mpc8xx: Mpc8xxTargetDescription, Mpc860;
);
snapshot_tests!(superh, BigEndian,
    register_round_trip_sh: ShDescription, SH1;
    register_round_trip_sh_dsp: ShDspDescription, SH1Dsp;
    register_round_trip_sh2: Sh2Description, SH2;
    register_round_trip_sh2a: Sh2ADescription, SH2A;
    register_round_trip_sh2a_no_fpu: Sh2ANoFpuDescription, SH2ANoFpu;
    register_round_trip_sh2e: Sh2EDescription, SH2E;
    register_round_trip_sh3: Sh3Description, SH3;
    register_round_trip_sh3e: Sh3EDescription, SH3E;
    register_round_trip_sh3_dsp: Sh3DspDescription, SH3Dsp;
    register_round_trip_sh4: Sh4Description, SH4;
    register_round_trip_sh4_no_fpu: Sh4NoFpuDescription, SH4NoFpu;
    register_round_trip_sh4a: Sh4ADescription, SH4A;
    register_round_trip_sh4a_no_fpu: Sh4ANoFpuDescription, SH4ANoFpu;
    register_round_trip_sh4al_dsp: Sh4ALDspDescription, SH4ALDsp;
);

#[test]
fn register_round_trip_mips32_little_endian() {
    use styx_core::arch::mips32::{gdb_targets::Mips32CpuTargetDescription, variants::Mips324kp};
    check_snapshot::<Mips32CpuTargetDescription>(&Mips324kp {}, ArchEndian::LittleEndian);
}
