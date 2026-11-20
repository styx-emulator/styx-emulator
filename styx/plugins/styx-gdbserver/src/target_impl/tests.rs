// SPDX-License-Identifier: BSD-2-Clause
mod pcode_registers;
mod snapshots;
mod unavailable_registers;

use super::*;
use styx_core::arch::RegisterValue;

/// In-memory register backend shared by the snapshot and unavailable-register tests.
/// Registers absent from `values` report an access error.
struct RegisterCpu {
    arch: &'static dyn ArchitectureDef,
    endian: ArchEndian,
    values: BTreeMap<ArchRegister, RegisterValue>,
}

impl std::fmt::Debug for RegisterCpu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterCpu")
            .field("values", &self.values)
            .finish()
    }
}

impl Hookable for RegisterCpu {
    fn add_hook(
        &mut self,
        _: StyxHook,
    ) -> Result<styx_core::hooks::HookToken, styx_core::hooks::AddHookError> {
        unreachable!()
    }
    fn delete_hook(
        &mut self,
        _: styx_core::hooks::HookToken,
    ) -> Result<(), styx_core::hooks::DeleteHookError> {
        unreachable!()
    }
}

impl CpuBackend for RegisterCpu {
    fn architecture(&self) -> &dyn ArchitectureDef {
        self.arch
    }

    fn endian(&self) -> ArchEndian {
        self.endian
    }

    fn read_register_raw(&mut self, reg: ArchRegister) -> Result<RegisterValue, ReadRegisterError> {
        self.values
            .get(&reg)
            .copied()
            .ok_or(ReadRegisterError::RegisterNotAvailable(reg))
    }

    fn write_register_raw(
        &mut self,
        reg: ArchRegister,
        value: RegisterValue,
    ) -> Result<(), WriteRegisterError> {
        let current = self
            .values
            .get_mut(&reg)
            .ok_or(WriteRegisterError::RegisterNotAvailable(reg))?;
        if *current != value {
            return Err(WriteRegisterError::RegisterBadSize(
                value.to_bit_size() as u32,
                reg,
            ));
        }
        *current = value;
        Ok(())
    }

    fn execute(
        &mut self,
        _: &mut Mmu,
        _: &mut EventController,
        _: u64,
    ) -> Result<styx_core::cpu::ExecutionReport, UnknownError> {
        unreachable!()
    }
    fn stop(&mut self) {
        unreachable!()
    }
    fn context_save(&mut self) -> Result<(), UnknownError> {
        unreachable!()
    }
    fn context_restore(&mut self) -> Result<(), UnknownError> {
        unreachable!()
    }
    fn pc(&mut self) -> Result<u64, UnknownError> {
        unreachable!()
    }
    fn set_pc(&mut self, _: u64) -> Result<(), UnknownError> {
        unreachable!()
    }
}
