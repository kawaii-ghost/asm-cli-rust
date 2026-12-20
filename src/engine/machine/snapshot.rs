use super::super::statics::StaticManager;
use super::{Machine, MachineError};

#[derive(Clone, Debug)]
enum SimdUndoState {
    Xmm(Vec<u128>),
    Ymm(Vec<[u8; 32]>),
    Zmm { regs: Vec<[u8; 64]>, k: [u64; 8] },
}

#[derive(Clone, Debug)]
pub struct MachineSnapshot {
    regs: Vec<(String, u64)>,
    simd: SimdUndoState,
    mxcsr: u32,
    stack_addr: u64,
    stack_bytes: Vec<u8>,
    data_bytes: Vec<u8>,
    bss_bytes: Vec<u8>,
    text_cursor: usize,
    statics: StaticManager,
}

const MAX_UNDO_SNAPSHOTS: usize = 32;

impl<'a> Machine<'a> {
    pub fn push_undo_snapshot(&mut self) {
        let mut regs = Vec::new();
        for &name in &self.sorted_reg_names {
            if matches!(name, "end" | "fs" | "gs" | "cs" | "ss" | "ds" | "es") {
                continue;
            }
            if let Ok(val) = self.reg_read_by_name(name) {
                regs.push((name.to_string(), val));
            }
        }

        let (stack_addr, stack_bytes) = if let Ok(sp) = self.reg_read_by_name(self.sp_name) {
            let aligned_sp = sp & !0xFu64;
            let addr = aligned_sp.saturating_sub(256);
            match self.read_mem(addr, 512) {
                Ok(bytes) => (addr, bytes),
                Err(_) => (0, Vec::new()),
            }
        } else {
            (0, Vec::new())
        };

        let layout = self.statics.layout();
        let data_used = self.statics.data_used();
        let data_bytes = if data_used > 0 {
            self.read_mem(layout.data_base, data_used)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let bss_used = self.statics.bss_used();
        let bss_bytes = if bss_used > 0 {
            self.read_mem(layout.bss_base, bss_used).unwrap_or_default()
        } else {
            Vec::new()
        };

        let (simd, mxcsr) = if self.supports_zmm() {
            let (zmm_all, k, mx) = self
                .read_zmm_state()
                .unwrap_or(([[0; 64]; 32], [0; 8], 0x1f80));
            (
                SimdUndoState::Zmm {
                    regs: zmm_all.to_vec(),
                    k,
                },
                mx,
            )
        } else if self.supports_ymm() {
            let (ymm_all, mx) = self.read_ymm_state().unwrap_or(([[0; 32]; 16], 0x1f80));
            (SimdUndoState::Ymm(ymm_all[..self.xmm_count()].to_vec()), mx)
        } else {
            let (xmm_all, mx) = self.read_xmm_state().unwrap_or(([0; 16], 0x1f80));
            (SimdUndoState::Xmm(xmm_all[..self.xmm_count()].to_vec()), mx)
        };

        if self.undo_stack.len() >= MAX_UNDO_SNAPSHOTS {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(MachineSnapshot {
            regs,
            simd,
            mxcsr,
            stack_addr,
            stack_bytes,
            data_bytes,
            bss_bytes,
            text_cursor: self.text_cursor,
            statics: self.statics.clone(),
        });
    }

    pub fn undo(&mut self) -> Result<usize, String> {
        let Some(snap) = self.undo_stack.pop() else {
            return Err("nothing to undo".to_string());
        };
        for (name, val) in snap.regs {
            self.reg_write_by_name(&name, val)
                .map_err(|e| format!("failed to restore {}: {:?}", name, e))?;
        }
        match snap.simd {
            SimdUndoState::Xmm(regs) => {
                for (idx, val) in regs.iter().enumerate() {
                    self.write_xmm(idx, *val)
                        .map_err(|e| format!("failed to restore xmm{}: {:?}", idx, e))?;
                }
            }
            SimdUndoState::Ymm(regs) => {
                for (idx, val) in regs.iter().enumerate() {
                    self.write_ymm(idx, *val)
                        .map_err(|e| format!("failed to restore ymm{}: {:?}", idx, e))?;
                }
            }
            SimdUndoState::Zmm { regs, k } => {
                for (idx, val) in regs.iter().enumerate() {
                    self.write_zmm(idx, *val)
                        .map_err(|e| format!("failed to restore zmm{}: {:?}", idx, e))?;
                }
                for (idx, val) in k.iter().enumerate() {
                    let _ = self.write_k(idx, *val);
                }
            }
        }
        self.write_mxcsr(snap.mxcsr)
            .map_err(|e| format!("failed to restore mxcsr: {:?}", e))?;
        if !snap.stack_bytes.is_empty() {
            let _ = self.write_mem(snap.stack_addr, &snap.stack_bytes);
        }
        let layout = self.statics.layout();
        if !snap.data_bytes.is_empty() {
            self.write_mem(layout.data_base, &snap.data_bytes)
                .map_err(|e| format!("failed to restore .data: {:?}", e))?;
        }
        if !snap.bss_bytes.is_empty() {
            self.write_mem(layout.bss_base, &snap.bss_bytes)
                .map_err(|e| format!("failed to restore .bss: {:?}", e))?;
        }
        self.text_cursor = snap.text_cursor;
        self.statics = snap.statics;
        Ok(self.undo_stack.len())
    }

    pub fn reset(&mut self) -> Result<(), MachineError> {
        let mut fresh = Self::new_from_arch_with_backend(&self.arch_name, self.backend())?;
        if let Some((sp, fp, begin, size, prot)) = self.unicorn_init {
            fresh.configure_unicorn(sp, fp, begin, size, prot)?;
        }
        let cur_syntax = self.syntax_name().to_string();
        if cur_syntax != fresh.syntax_name() {
            fresh.set_syntax_by_name(&cur_syntax)?;
        }
        let cur_trace = self.trace_enabled();
        if self.backend() == super::Backend::Native && cur_trace != fresh.trace_enabled() {
            fresh
                .set_trace_enabled(cur_trace)
                .map_err(MachineError::Native)?;
        }
        *self = fresh;
        Ok(())
    }
}
