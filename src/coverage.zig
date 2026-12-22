const std = @import("std");
const ir = @import("ir/ir.zig");

const Verification = enum {
    generic,
    opcode_specific,
};

const Simulation = enum {
    handled,
    rejected_external,
};

const OpcodeCoverage = struct {
    opcode: ir.Opcode,
    produces_value: bool,
    terminator: bool,
    verification: Verification,
    simulation: Simulation,
    native: enum { handled },
};

/// Exhaustive audit of IR consumers. Verification's `generic` level includes
/// operand-slot, value-result, block-termination, and predecessor checks;
/// selected opcodes additionally have opcode-specific type/shape rules.
const opcode_coverage = [_]OpcodeCoverage{
    .{ .opcode = .iconst, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fconst, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .add, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .sub, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .mul, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .sdiv, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .udiv, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .srem, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .urem, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .and_op, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .or_op, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .xor_op, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .shl, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .shr, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fadd, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fsub, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fmul, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fdiv, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_eq, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_ne, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_slt, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_sle, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_sgt, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_sge, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_ult, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_ule, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_ugt, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .icmp_uge, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fcmp_oeq, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fcmp_one, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fcmp_olt, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fcmp_ole, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fcmp_ogt, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .fcmp_oge, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .br, .produces_value = false, .terminator = true, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .cond_br, .produces_value = false, .terminator = true, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .table_switch, .produces_value = false, .terminator = true, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .ret, .produces_value = false, .terminator = true, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .ret_void, .produces_value = false, .terminator = true, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .trap, .produces_value = false, .terminator = true, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .call, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .call_ptr, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .extern_call, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .rejected_external, .native = .handled },
    .{ .opcode = .alloca, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .load, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .store, .produces_value = false, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .ptr_add, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .malloc, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .global_addr, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .func_addr, .produces_value = true, .terminator = false, .verification = .generic, .simulation = .handled, .native = .handled },
    .{ .opcode = .sext, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .zext, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .trunc, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .fptosi, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .sitofp, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .fptrunc, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .fpext, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .inttoptr, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .ptrtoint, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .bitcast, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
    .{ .opcode = .phi, .produces_value = true, .terminator = false, .verification = .opcode_specific, .simulation = .handled, .native = .handled },
};

test "coverage: every IR opcode has exactly one complete consumer disposition" {
    const field_names = @typeInfo(ir.Opcode).@"enum".field_names;
    try std.testing.expectEqual(field_names.len, opcode_coverage.len);
    inline for (field_names) |field_name| {
        var matches: usize = 0;
        for (opcode_coverage) |entry| {
            if (std.mem.eql(u8, field_name, @tagName(entry.opcode))) matches += 1;
        }
        if (matches != 1) std.debug.print("IR coverage for {s}: {d} entries\n", .{ field_name, matches });
        try std.testing.expectEqual(@as(usize, 1), matches);
    }

    for (opcode_coverage) |entry| {
        const inst = ir.Instruction{
            .opcode = entry.opcode,
            .type_idx = @fromBackingInt(0),
            .operands = .{ .start = 0, .len = 0 },
        };
        try std.testing.expectEqual(entry.produces_value, inst.producesValue());
        try std.testing.expectEqual(entry.terminator, inst.isTerminator());
    }
}

test "coverage: only external calls are intentionally unsupported by the simulator" {
    for (opcode_coverage) |entry| {
        const should_reject = entry.opcode == .extern_call;
        try std.testing.expectEqual(should_reject, entry.simulation == .rejected_external);
    }
}
