//! By convention, root.zig is the root source file when making a package.
const std = @import("std");

pub const ir = @import("ir/ir.zig");
pub const codegen = @import("x86/codegen.zig");
pub const obj_elf = @import("obj/obj_elf.zig");
pub const obj_pe = @import("obj/obj_pe.zig");
pub const api = @import("api.zig");
pub const host = @import("host.zig");
pub const sim = @import("sim/sim.zig");
pub const check_codegen = @import("x86/check_codegen.zig");
pub const disasm = @import("x86/disasm.zig");
pub const verify_ir = @import("ir/verify_ir.zig");
pub const reader = @import("ir/reader.zig");
pub const ferro = @import("ferro/ferro.zig");
pub const ferro_types = @import("ferro/ferro_types.zig");
pub const ferro_reader = @import("ferro/ferro_reader.zig");
pub const ferro_resolver = @import("ferro/ferro_resolver.zig");
pub const ferro_reloc = @import("ferro/ferro_reloc.zig");
pub const ferro_elf = @import("ferro/ferro_elf.zig");
pub const ferro_pe = @import("ferro/ferro_pe.zig");
pub const coverage = @import("coverage.zig");

test {
    _ = @import("ir/ir.zig");
    _ = @import("x86/codegen.zig");
    _ = @import("obj/obj_elf.zig");
    _ = @import("obj/obj_pe.zig");
    _ = @import("api.zig");
    _ = @import("host.zig");
    _ = @import("sim/sim.zig");
    _ = @import("ir/verify_ir.zig");
    _ = @import("ir/reader.zig");
    _ = @import("closure_tests.zig");
    _ = @import("x86/check_codegen.zig");
    _ = @import("x86/disasm.zig");
    _ = @import("ferro/ferro.zig");
    _ = @import("ferro/ferro_types.zig");
    _ = @import("ferro/ferro_reader.zig");
    _ = @import("ferro/ferro_resolver.zig");
    _ = @import("ferro/ferro_reloc.zig");
    _ = @import("ferro/ferro_elf.zig");
    _ = @import("ferro/ferro_pe.zig");
    _ = @import("coverage.zig");
}
