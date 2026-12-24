//! Reader for the versioned wfr_abi textual IR format.
//!
//! Parsing preserves declaration order and every serialized index. Successful
//! parsing includes structural reference checks and Tungsten IR verification,
//! so the returned context is ready for native object emission.

const std = @import("std");
const api = @import("../api.zig");
const ir = @import("ir.zig");
const verify_ir = @import("verify_ir.zig");
const ferro = @import("../ferro/ferro.zig");

const Allocator = std.mem.Allocator;

pub const ParseError = error{
    MalformedInput,
    VerificationFailed,
};

pub const Diagnostic = struct {
    pub const Kind = enum { syntax, verification };

    kind: Kind = .syntax,
    /// One-based source line, or zero for a module-level verification error.
    line: usize = 0,
    /// One-based byte column, or zero for a module-level verification error.
    column: usize = 0,
    /// Valid until this diagnostic is reused or goes out of scope.
    message: []const u8 = "",
    storage: [512]u8 = undefined,

    fn set(
        self: *Diagnostic,
        kind: Kind,
        line: usize,
        column: usize,
        comptime format: []const u8,
        args: anytype,
    ) void {
        self.kind = kind;
        self.line = line;
        self.column = column;
        self.message = std.fmt.bufPrint(&self.storage, format, args) catch "diagnostic message is too long";
    }
};

/// Parse and verify one wfr_abi module. The caller owns the returned context.
/// When supplied, `diagnostic` describes the first syntax or verification error.
pub fn parse(gpa: Allocator, source: []const u8, diagnostic: ?*Diagnostic) !*api.Context {
    if (diagnostic) |d| d.* = .{};
    var parser = Parser{
        .gpa = gpa,
        .source = source,
        .diagnostic = diagnostic,
        .scratch = gpa,
    };
    errdefer if (parser.ctx) |ctx| ctx.deinit();
    try parser.parseModule();
    return parser.ctx.?;
}

/// Parse, verify, and emit a relocatable object for the target in `source`.
/// The returned bytes are owned by `gpa`.
pub fn emitObject(gpa: Allocator, source: []const u8, diagnostic: ?*Diagnostic) ![]u8 {
    const ctx = try parse(gpa, source, diagnostic);
    defer ctx.deinit();
    return ctx.emitObject();
}

const PendingRelocation = struct {
    owner: u32,
    slot: u32,
    name: []const u8,
    line: usize,
    column: usize,
};

const ParsedRelocation = struct {
    offset: u64,
    name: []const u8,
    line: usize,
    column: usize,
};

const ParsedInstruction = struct {
    opcode: ir.Opcode,
    type_idx: ir.TypeIdx,
    operands: []const u32,
};

const ParsedBlock = struct {
    first_inst: ?u32 = null,
    instructions: std.ArrayList(ParsedInstruction) = .empty,
};

const Parser = struct {
    gpa: Allocator,
    source: []const u8,
    pos: usize = 0,
    line: usize = 1,
    column: usize = 1,
    diagnostic: ?*Diagnostic,
    ctx: ?*api.Context = null,
    current_function: u32 = 0,
    current_block: u32 = 0,
    current_param_count: u32 = 0,
    scratch: Allocator,
    parsed_blocks: std.ArrayList(ParsedBlock) = .empty,
    pending_relocations: std.ArrayList(PendingRelocation) = .empty,

    fn parseModule(self: *Parser) !void {
        defer self.pending_relocations.deinit(self.gpa);

        try self.expect("wfr_abi ");
        const version_line = self.line;
        const version_column = self.column;
        const version = try self.parseUnsigned(u32);
        if (version != ir.wfr_abi_version) {
            return self.failAt(.syntax, version_line, version_column, "unsupported wfr_abi version {d}; expected {d}", .{ version, ir.wfr_abi_version });
        }
        try self.expectNewline();
        try self.expect("target ");
        const target = if (self.consume("linux_x86_64"))
            ferro.Target.linux_x86_64
        else if (self.consume("windows_x86_64"))
            ferro.Target.windows_x86_64
        else
            return self.fail("unknown target; expected linux_x86_64 or windows_x86_64", .{});
        try self.expectNewline();
        try self.expectNewline();

        self.ctx = try api.Context.init(self.gpa, target);

        var type_count: usize = 0;
        while (self.startsWith("type ")) : (type_count += 1) try self.parseTypeDeclaration();
        if (type_count > 0) {
            try self.validateTypeTable();
            try self.expectNewline();
        }

        var extern_count: usize = 0;
        while (self.startsWith("extern ")) : (extern_count += 1) try self.parseExternDeclaration();
        if (extern_count > 0) try self.expectNewline();

        var global_count: usize = 0;
        while (self.startsWith("global ")) : (global_count += 1) try self.parseGlobalDeclaration();
        if (global_count > 0) try self.expectNewline();
        try self.resolvePendingRelocations();

        while (!self.atEnd()) {
            if (!self.startsWith("fn @")) return self.fail("expected a function declaration or end of input", .{});
            try self.parseFunction();
        }
        try self.validateFunctionReferences();
        try self.validateFnArrayReferences();
        try self.runVerifier();
    }

    fn parseTypeDeclaration(self: *Parser) !void {
        try self.expect("type %t");
        const index = try self.parseUnsigned(u32);
        if (index != self.ctx.?.module.types.items.len) {
            return self.fail("type index {d} does not match declaration index {d}", .{ index, self.ctx.?.module.types.items.len });
        }
        try self.expect(" = ");

        if (self.consume("void")) {
            _ = try self.ctx.?.voidType();
        } else if (self.consume("bool")) {
            _ = try self.ctx.?.boolType();
        } else if (self.consume("f16")) {
            _ = try self.ctx.?.floatType(.f16);
        } else if (self.consume("f32")) {
            _ = try self.ctx.?.floatType(.f32);
        } else if (self.consume("f64")) {
            _ = try self.ctx.?.floatType(.f64);
        } else if (self.consume("i")) {
            _ = try self.ctx.?.intType(true, try self.parseUnsigned(u16));
        } else if (self.consume("u")) {
            _ = try self.ctx.?.intType(false, try self.parseUnsigned(u16));
        } else if (self.consume("ptr ")) {
            _ = try self.ctx.?.ptrType(try self.parseTypeRef());
        } else if (self.consume("fn_value ")) {
            _ = try self.ctx.?.fnValueType(try self.parseTypeRef());
        } else if (self.consume("fn(")) {
            var params: std.ArrayList(ir.TypeIdx) = .empty;
            defer params.deinit(self.gpa);
            if (!self.consume(")")) {
                while (true) {
                    try params.append(self.gpa, try self.parseTypeRef());
                    if (self.consume(")")) break;
                    try self.expect(", ");
                }
            }
            try self.expect(" -> ");
            const return_type = try self.parseTypeRef();
            _ = try self.ctx.?.funcType(return_type, params.items);
        } else {
            return self.fail("unknown type definition", .{});
        }
        try self.expectNewline();
    }

    fn validateTypeTable(self: *Parser) !void {
        for (self.ctx.?.module.types.items) |ty| switch (ty) {
            .pointer => |ptr| try self.validateTypeIndex(ptr.elem),
            .function_value => |fv| try self.validateTypeIndex(fv.signature),
            .function => |func| {
                try self.validateTypeIndex(func.return_type);
                for (func.param_types) |param| try self.validateTypeIndex(param);
            },
            else => {},
        };
    }

    fn parseExternDeclaration(self: *Parser) !void {
        try self.expect("extern ");
        const name = try self.parseSymbol();
        for (self.ctx.?.module.externs.items) |ext| {
            if (std.mem.eql(u8, self.ctx.?.module.strings.get(ext.name), name)) {
                return self.fail("duplicate extern declaration '{s}'", .{name});
            }
        }
        _ = try self.ctx.?.builder.addExtern(name);
        try self.expectNewline();
    }

    fn parseGlobalDeclaration(self: *Parser) !void {
        try self.expect("global @");
        const name = try self.parseSymbol();
        try self.expect(" = ");

        if (self.consume("string ")) {
            const data = try self.parseStringLiteral();
            defer self.gpa.free(data);
            _ = try self.ctx.?.addStringGlobal(name, data);
        } else if (self.consume("fn_array ")) {
            try self.expect("[");
            var funcs: std.ArrayList(ir.FunctionIdx) = .empty;
            defer funcs.deinit(self.gpa);
            if (!self.consume("]")) {
                while (true) {
                    try funcs.append(self.gpa, try self.parseFunctionRef());
                    if (self.consume("]")) break;
                    try self.expect(", ");
                }
            }
            _ = try self.ctx.?.addFnArrayGlobal(name, funcs.items);
        } else {
            const mutable = if (self.consume("const "))
                false
            else if (self.consume("mut "))
                true
            else
                return self.fail("expected string, const data, mut data, or fn_array global", .{});
            try self.expect("data ");
            try self.expect("[");
            var bytes: std.ArrayList(u8) = .empty;
            defer bytes.deinit(self.gpa);
            if (!self.consume("]")) {
                while (true) {
                    try bytes.append(self.gpa, try self.parseUnsigned(u8));
                    if (self.consume("]")) break;
                    try self.expect(", ");
                }
            }

            var parsed_relocations: std.ArrayList(ParsedRelocation) = .empty;
            defer parsed_relocations.deinit(self.gpa);
            var relocations: std.ArrayList(ir.DataRelocation) = .empty;
            defer relocations.deinit(self.gpa);
            if (self.consume(" reloc [")) {
                if (!self.consume("]")) {
                    while (true) {
                        const relocation_line = self.line;
                        const relocation_column = self.column;
                        const offset = try self.parseUnsigned(u64);
                        try self.expect(":@");
                        const target_name = try self.parseSymbol();
                        try parsed_relocations.append(self.gpa, .{
                            .offset = offset,
                            .name = target_name,
                            .line = relocation_line,
                            .column = relocation_column,
                        });
                        try relocations.append(self.gpa, .{ .offset = offset, .global = @fromBackingInt(0) });
                        if (self.consume("]")) break;
                        try self.expect(", ");
                    }
                }
            }

            const owner = try self.ctx.?.addDataGlobal(name, bytes.items, mutable, relocations.items);
            for (parsed_relocations.items, 0..) |relocation, slot| {
                try self.pending_relocations.append(self.gpa, .{
                    .owner = @backingInt(owner),
                    .slot = @intCast(slot),
                    .name = relocation.name,
                    .line = relocation.line,
                    .column = relocation.column,
                });
            }
        }
        try self.expectNewline();
    }

    fn resolvePendingRelocations(self: *Parser) !void {
        for (self.pending_relocations.items) |pending| {
            const target = self.findGlobal(pending.name) orelse {
                return self.failAt(.verification, pending.line, pending.column, "relocation refers to unknown global '@{s}'", .{pending.name});
            };
            const global = &self.ctx.?.module.globals.items[pending.owner];
            switch (global.kind) {
                .data => |*data| @constCast(data.relocations)[pending.slot].global = target,
                else => unreachable,
            }
        }
    }

    fn parseFunction(self: *Parser) !void {
        try self.expect("fn @");
        const name = try self.parseSymbol();
        try self.expect("() {");
        try self.expectNewline();
        try self.expect("  .return-type ");
        const return_type = try self.parseTypeRef();
        try self.validateTypeIndex(return_type);
        try self.expectNewline();
        try self.expect("  .param-count ");
        const param_count = try self.parseUnsigned(u32);
        try self.expectNewline();

        const function = try self.ctx.?.addFunction(name, return_type, param_count);
        self.current_function = @backingInt(function);
        self.current_param_count = param_count;
        self.ctx.?.setCurrentFunction(function);

        var scratch_arena = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch_arena.deinit();
        const previous_scratch = self.scratch;
        defer self.scratch = previous_scratch;
        self.scratch = scratch_arena.allocator();
        self.parsed_blocks = .empty;

        while (self.startsWith("  bb")) try self.parseBlock();
        try self.expect("}");
        try self.expectNewline();
        try self.expectNewline();
        try self.materializeFunction(function);
        try self.validateFunctionBody(function);
    }

    fn parseBlock(self: *Parser) !void {
        try self.expect("  bb");
        const index = try self.parseUnsigned(u32);
        if (index != self.parsed_blocks.items.len) {
            return self.fail("block index {d} does not match declaration index {d}", .{ index, self.parsed_blocks.items.len });
        }
        try self.expect(":");
        try self.expectNewline();

        self.current_block = index;
        try self.parsed_blocks.append(self.scratch, .{});
        while (self.startsWith("    ")) {
            try self.expect("    ");
            try self.parseInstruction();
        }
    }

    fn parseInstruction(self: *Parser) !void {
        var result: ?u32 = null;
        if (!self.atEnd() and self.source[self.pos] == '%') {
            result = try self.parseValueRef();
            try self.expect(" = ");
        }

        const name = try self.parseWord();
        var opcode = opcodeFromName(name) orelse return self.fail("unknown instruction opcode '{s}'", .{name});
        if (std.mem.eql(u8, name, "icmp") or std.mem.eql(u8, name, "fcmp")) {
            try self.expect(" ");
            const predicate = try self.parseWord();
            opcode = opcodeFromPredicate(name[0] == 'f', predicate) orelse {
                return self.fail("unknown {s} predicate '{s}'", .{ name, predicate });
            };
        }
        var operands: std.ArrayList(u32) = .empty;
        defer operands.deinit(self.scratch);
        var type_idx: ir.TypeIdx = @fromBackingInt(0);

        switch (opcode) {
            .iconst => {
                try self.expect(" ");
                const value = try self.parseSigned(i64);
                const bits: u64 = @bitCast(value);
                try operands.appendSlice(self.scratch, &.{ @truncate(bits), @truncate(bits >> 32) });
                type_idx = try self.parseTypeSuffix();
            },
            .fconst => {
                try self.expect(" ");
                const bits = try self.parseHex64();
                try operands.appendSlice(self.scratch, &.{ @truncate(bits), @truncate(bits >> 32) });
                type_idx = try self.parseTypeSuffix();
            },
            .add,
            .sub,
            .mul,
            .sdiv,
            .udiv,
            .srem,
            .urem,
            .and_op,
            .or_op,
            .xor_op,
            .shl,
            .shr,
            .fadd,
            .fsub,
            .fmul,
            .fdiv,
            => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                try self.expect(", ");
                try operands.append(self.scratch, try self.parseValueRef());
                type_idx = try self.parseTypeSuffix();
            },
            .icmp_eq,
            .icmp_ne,
            .icmp_slt,
            .icmp_sle,
            .icmp_sgt,
            .icmp_sge,
            .icmp_ult,
            .icmp_ule,
            .icmp_ugt,
            .icmp_uge,
            .fcmp_oeq,
            .fcmp_one,
            .fcmp_olt,
            .fcmp_ole,
            .fcmp_ogt,
            .fcmp_oge,
            => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                try self.expect(", ");
                try operands.append(self.scratch, try self.parseValueRef());
                type_idx = try self.parseTypeSuffix();
            },
            .br => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseBlockRef());
            },
            .cond_br => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                try self.expect(", ");
                try operands.append(self.scratch, try self.parseBlockRef());
                try self.expect(", ");
                try operands.append(self.scratch, try self.parseBlockRef());
            },
            .table_switch => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                try self.expect(", ");
                const first = try self.parseSigned(i64);
                const bits: u64 = @bitCast(first);
                try operands.appendSlice(self.scratch, &.{ @truncate(bits), @truncate(bits >> 32) });
                try self.expect(", [");
                var targets: std.ArrayList(u32) = .empty;
                defer targets.deinit(self.scratch);
                if (!self.consume("]")) {
                    while (true) {
                        try targets.append(self.scratch, try self.parseBlockRef());
                        if (self.consume("]")) break;
                        try self.expect(", ");
                    }
                }
                if (targets.items.len == 0) return self.fail("table_switch must contain at least one target", .{});
                if (targets.items.len > std.math.maxInt(u16) - 4) return self.fail("too many table_switch targets", .{});
                try operands.append(self.scratch, @intCast(targets.items.len));
                try operands.appendSlice(self.scratch, targets.items);
            },
            .ret => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
            },
            .ret_void, .trap => {},
            .call, .call_ptr, .extern_call => {
                try self.expect(" ");
                if (opcode == .call) {
                    try operands.append(self.scratch, @backingInt(try self.parseFunctionRef()));
                } else if (opcode == .call_ptr) {
                    try operands.append(self.scratch, try self.parseValueRef());
                } else {
                    const extern_line = self.line;
                    const extern_column = self.column;
                    const extern_name = try self.parseSymbol();
                    const extern_idx = self.findExtern(extern_name) orelse {
                        return self.failAt(.verification, extern_line, extern_column, "call refers to undeclared extern '{s}'", .{extern_name});
                    };
                    try operands.append(self.scratch, extern_idx);
                }
                try self.expect("(");
                if (!self.consume(")")) {
                    while (true) {
                        try operands.append(self.scratch, try self.parseValueRef());
                        if (self.consume(")")) break;
                        try self.expect(", ");
                    }
                }
                type_idx = try self.parseTypeSuffix();
            },
            .alloca => {
                if (!self.startsWith(" : ")) {
                    try self.expect(" ");
                    try operands.append(self.scratch, try self.parseUnsigned(u32));
                }
                type_idx = try self.parseTypeSuffix();
            },
            .load, .malloc => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                type_idx = try self.parseTypeSuffix();
            },
            .store, .ptr_add => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                try self.expect(", ");
                try operands.append(self.scratch, try self.parseValueRef());
                type_idx = try self.parseTypeSuffix();
            },
            .global_addr => {
                try self.expect(" @");
                const global_line = self.line;
                const global_column = self.column;
                const global_name = try self.parseSymbol();
                const global = self.findGlobal(global_name) orelse {
                    return self.failAt(.verification, global_line, global_column, "unknown global '@{s}'", .{global_name});
                };
                try operands.append(self.scratch, @backingInt(global));
                type_idx = try self.parseTypeSuffix();
            },
            .func_addr => {
                try self.expect(" ");
                try operands.append(self.scratch, @backingInt(try self.parseFunctionRef()));
                type_idx = try self.parseTypeSuffix();
            },
            .sext,
            .zext,
            .trunc,
            .fptosi,
            .sitofp,
            .fptrunc,
            .fpext,
            .inttoptr,
            .ptrtoint,
            .bitcast,
            => {
                try self.expect(" ");
                try operands.append(self.scratch, try self.parseValueRef());
                type_idx = try self.parseTypeSuffix();
            },
            .phi => {
                try self.expect(" [ ");
                try operands.append(self.scratch, try self.parseValueRef());
                try self.expect(", ");
                try operands.append(self.scratch, try self.parseBlockRef());
                try self.expect(" ]");
                while (self.consume(", [ ")) {
                    try operands.append(self.scratch, try self.parseValueRef());
                    try self.expect(", ");
                    try operands.append(self.scratch, try self.parseBlockRef());
                    try self.expect(" ]");
                }
                type_idx = try self.parseTypeSuffix();
            },
        }

        try self.validateTypeIndexForInstruction(opcode, type_idx);
        try self.recordInstruction(opcode, type_idx, operands.items, result);
        try self.expectNewline();
    }

    fn recordInstruction(
        self: *Parser,
        opcode: ir.Opcode,
        type_idx: ir.TypeIdx,
        operands: []const u32,
        result: ?u32,
    ) !void {
        const block = &self.parsed_blocks.items[self.current_block];
        const instruction_index = block.instructions.items.len;
        if (opcodeProducesValue(opcode)) {
            const actual = result orelse return self.fail("{s} requires an explicit SSA result", .{@tagName(opcode)});
            if (block.first_inst) |first_inst| {
                const expected = @as(u64, self.current_param_count) + first_inst + instruction_index;
                if (actual != expected) {
                    return self.fail("incorrect result slot %{d} for {s}; expected %{d}", .{ actual, @tagName(opcode), expected });
                }
            } else {
                const offset = @as(u64, self.current_param_count) + instruction_index;
                if (actual < offset or actual - offset > std.math.maxInt(u32)) {
                    return self.fail("result slot %{d} cannot anchor this block", .{actual});
                }
                block.first_inst = @intCast(actual - offset);
            }
        } else if (result != null) {
            return self.fail("{s} does not produce an SSA result", .{@tagName(opcode)});
        }
        if (operands.len > std.math.maxInt(u16)) return self.fail("instruction has too many operands", .{});

        try block.instructions.append(self.scratch, .{
            .opcode = opcode,
            .type_idx = type_idx,
            .operands = try self.scratch.dupe(u32, operands),
        });
    }

    fn materializeFunction(self: *Parser, function: ir.FunctionIdx) !void {
        const blocks = self.parsed_blocks.items;
        const assignments = try self.scratch.alloc(?u32, blocks.len);
        @memset(assignments, null);

        var anchored_end: usize = 0;
        var unanchored_size: usize = 0;
        var unanchored_count: usize = 0;
        for (blocks, 0..) |block, block_idx| {
            if (block.first_inst) |first_inst| {
                assignments[block_idx] = first_inst;
                anchored_end = @max(anchored_end, @as(usize, first_inst) + block.instructions.items.len);
            } else if (block.instructions.items.len == 0) {
                assignments[block_idx] = 0;
            } else {
                unanchored_size += block.instructions.items.len;
                unanchored_count += 1;
            }
        }

        const capacity = anchored_end + unanchored_size;
        const owners = try self.scratch.alloc(?u32, capacity);
        @memset(owners, null);
        for (blocks, 0..) |block, block_idx| {
            const first_inst = block.first_inst orelse continue;
            for (0..block.instructions.items.len) |offset| {
                const physical_index = @as(usize, first_inst) + offset;
                if (owners[physical_index] != null) {
                    return self.fail("blocks bb{d} and bb{d} overlap at instruction index {d}", .{
                        owners[physical_index].?,
                        block_idx,
                        physical_index,
                    });
                }
                owners[physical_index] = @intCast(block_idx);
            }
        }

        var remaining = unanchored_count;
        while (remaining > 0) {
            var placed = false;
            var cursor: usize = 0;
            while (cursor < capacity and !placed) {
                while (cursor < capacity and owners[cursor] != null) cursor += 1;
                const run_start = cursor;
                while (cursor < capacity and owners[cursor] == null) cursor += 1;
                const run_len = cursor - run_start;
                if (run_len == 0) continue;

                var selected: ?usize = null;
                for (blocks, 0..) |block, block_idx| {
                    if (assignments[block_idx] == null and block.instructions.items.len == run_len) {
                        selected = block_idx;
                        break;
                    }
                }
                if (selected == null) {
                    for (blocks, 0..) |block, block_idx| {
                        if (assignments[block_idx] == null and block.instructions.items.len <= run_len) {
                            selected = block_idx;
                            break;
                        }
                    }
                }
                if (selected) |block_idx| {
                    const len = blocks[block_idx].instructions.items.len;
                    assignments[block_idx] = @intCast(run_start);
                    for (run_start..run_start + len) |physical_index| owners[physical_index] = @intCast(block_idx);
                    remaining -= 1;
                    placed = true;
                }
            }
            if (!placed) return self.fail("cannot reconstruct non-contiguous basic block layout", .{});
        }

        var physical_len: usize = 0;
        for (blocks, 0..) |block, block_idx| {
            const first_inst = assignments[block_idx].?;
            physical_len = @max(physical_len, @as(usize, first_inst) + block.instructions.items.len);
        }
        if (physical_len > std.math.maxInt(u32)) return self.fail("function has too many instructions", .{});
        for (owners[0..physical_len], 0..) |owner, physical_index| {
            if (owner == null) return self.fail("instruction index {d} is not owned by any basic block", .{physical_index});
        }

        const func = self.ctx.?.getFunction(function);
        for (blocks, 0..) |block, block_idx| {
            try func.blocks.append(self.gpa, .{
                .first_inst = @fromBackingInt(assignments[block_idx].?),
                .inst_count = @intCast(block.instructions.items.len),
            });
        }
        for (0..physical_len) |physical_index| {
            const block_idx = owners[physical_index].?;
            const block = blocks[block_idx];
            const first_inst = assignments[block_idx].?;
            const parsed = block.instructions.items[physical_index - first_inst];
            if (func.extra_data.items.len > std.math.maxInt(u32)) return self.fail("function operand pool is too large", .{});
            const operand_start: u32 = @intCast(func.extra_data.items.len);
            try func.extra_data.appendSlice(self.gpa, parsed.operands);
            try func.instructions.append(self.gpa, .{
                .opcode = parsed.opcode,
                .type_idx = parsed.type_idx,
                .operands = .{ .start = operand_start, .len = @intCast(parsed.operands.len) },
            });
        }
    }

    fn validateFunctionBody(self: *Parser, function: ir.FunctionIdx) !void {
        const func = self.ctx.?.getFunction(function);
        const slot_count64 = @as(u64, func.param_count) + @as(u64, @intCast(func.instructions.items.len));
        if (slot_count64 > std.math.maxInt(u32)) return self.verificationFailure("function has too many SSA slots", .{});
        const slot_count: u32 = @intCast(slot_count64);

        for (func.instructions.items) |inst| {
            const ops = func.getOperands(inst.operands);
            for (ops, 0..) |operand, operand_idx| {
                if (isValueOperand(inst.opcode, operand_idx) and operand >= slot_count) {
                    return self.verificationFailure("use of out-of-range slot %{d} in {s}", .{ operand, @tagName(inst.opcode) });
                }
            }
            switch (inst.opcode) {
                .br => try self.validateBlockIndex(ops[0]),
                .cond_br => {
                    try self.validateBlockIndex(ops[1]);
                    try self.validateBlockIndex(ops[2]);
                },
                .table_switch => for (ops[4..]) |target| try self.validateBlockIndex(target),
                .phi => {
                    var i: usize = 1;
                    while (i < ops.len) : (i += 2) try self.validateBlockIndex(ops[i]);
                },
                else => {},
            }
        }
    }

    fn validateFunctionReferences(self: *Parser) !void {
        const function_count = self.ctx.?.module.functions.items.len;
        for (self.ctx.?.module.functions.items) |*func| {
            for (func.instructions.items) |inst| {
                const ops = func.getOperands(inst.operands);
                if (inst.opcode == .call or inst.opcode == .func_addr) {
                    if (ops[0] >= function_count) {
                        return self.verificationFailure("{s} refers to out-of-range function @fn{d}", .{ @tagName(inst.opcode), ops[0] });
                    }
                }
            }
        }
    }

    fn validateFnArrayReferences(self: *Parser) !void {
        const function_count = self.ctx.?.module.functions.items.len;
        for (self.ctx.?.module.globals.items) |global| switch (global.kind) {
            .fn_array => |funcs| for (funcs) |func| {
                if (func >= function_count) {
                    const name = self.ctx.?.module.strings.get(global.name);
                    return self.verificationFailure("fn_array global '@{s}' refers to out-of-range function @fn{d}", .{ name, func });
                }
            },
            else => {},
        };
    }

    fn runVerifier(self: *Parser) !void {
        var verifier = verify_ir.init(self.gpa, &self.ctx.?.module);
        defer verify_ir.deinit(&verifier);
        if (try verify_ir.verifyAll(&verifier) == 0) return;
        const report = verifier.reports.items[0];
        if (self.diagnostic) |d| {
            d.set(.verification, 0, 0, "function '{s}': {s}", .{ report.function, report.message });
        }
        return error.VerificationFailed;
    }

    fn validateTypeIndexForInstruction(self: *Parser, opcode: ir.Opcode, type_idx: ir.TypeIdx) !void {
        return switch (opcode) {
            .br, .cond_br, .table_switch, .ret, .ret_void, .trap => {},
            else => self.validateTypeIndex(type_idx),
        };
    }

    fn validateTypeIndex(self: *Parser, type_idx: ir.TypeIdx) !void {
        if (@backingInt(type_idx) >= self.ctx.?.module.types.items.len) {
            return self.verificationFailure("type reference %t{d} is out of range", .{@backingInt(type_idx)});
        }
    }

    fn validateBlockIndex(self: *Parser, block: u32) !void {
        if (block >= self.currentFunction().blocks.items.len) {
            return self.verificationFailure("block reference bb{d} is out of range", .{block});
        }
    }

    fn parseTypeSuffix(self: *Parser) !ir.TypeIdx {
        try self.expect(" : ");
        return self.parseTypeRef();
    }

    fn parseTypeRef(self: *Parser) !ir.TypeIdx {
        try self.expect("%t");
        return @fromBackingInt(try self.parseUnsigned(u32));
    }

    fn parseValueRef(self: *Parser) !u32 {
        try self.expect("%");
        return self.parseUnsigned(u32);
    }

    fn parseBlockRef(self: *Parser) !u32 {
        try self.expect("bb");
        return self.parseUnsigned(u32);
    }

    fn parseFunctionRef(self: *Parser) !ir.FunctionIdx {
        try self.expect("@fn");
        return @fromBackingInt(try self.parseUnsigned(u32));
    }

    fn parseStringLiteral(self: *Parser) ![]u8 {
        try self.expect("\"");
        var bytes: std.ArrayList(u8) = .empty;
        errdefer bytes.deinit(self.gpa);
        while (!self.atEnd()) {
            const byte = self.source[self.pos];
            if (byte == '"') {
                self.advance();
                return bytes.toOwnedSlice(self.gpa);
            }
            if (byte == '\n' or byte == '\r') return self.fail("unterminated string literal", .{});
            if (byte == '\\') {
                self.advance();
                if (self.atEnd()) return self.fail("unterminated string escape", .{});
                const escaped = self.source[self.pos];
                self.advance();
                switch (escaped) {
                    '"' => try bytes.append(self.gpa, '"'),
                    '\\' => try bytes.append(self.gpa, '\\'),
                    'n' => try bytes.append(self.gpa, '\n'),
                    'r' => try bytes.append(self.gpa, '\r'),
                    't' => try bytes.append(self.gpa, '\t'),
                    '0' => try bytes.append(self.gpa, 0),
                    'x' => {
                        const high = try self.parseHexDigit();
                        const low = try self.parseHexDigit();
                        try bytes.append(self.gpa, high * 16 + low);
                    },
                    else => return self.fail("unknown string escape '\\{c}'", .{escaped}),
                }
            } else {
                if (byte < 0x20 or byte > 0x7e) return self.fail("string bytes must be printable ASCII or escaped", .{});
                try bytes.append(self.gpa, byte);
                self.advance();
            }
        }
        return self.fail("unterminated string literal", .{});
    }

    fn parseHex64(self: *Parser) !u64 {
        try self.expect("0x");
        var value: u64 = 0;
        for (0..16) |_| value = value * 16 + try self.parseHexDigit();
        if (!self.atEnd() and isHex(self.source[self.pos])) return self.fail("fconst requires exactly 16 hexadecimal digits", .{});
        return value;
    }

    fn parseHexDigit(self: *Parser) !u8 {
        if (self.atEnd()) return self.fail("expected a lowercase hexadecimal digit", .{});
        const byte = self.source[self.pos];
        const value: u8 = if (byte >= '0' and byte <= '9')
            byte - '0'
        else if (byte >= 'a' and byte <= 'f')
            byte - 'a' + 10
        else
            return self.fail("expected a lowercase hexadecimal digit", .{});
        self.advance();
        return value;
    }

    fn parseSymbol(self: *Parser) ![]const u8 {
        if (self.atEnd() or !isSymbolStart(self.source[self.pos])) return self.fail("expected a symbol", .{});
        const start = self.pos;
        self.advance();
        while (!self.atEnd() and isSymbolRest(self.source[self.pos])) self.advance();
        return self.source[start..self.pos];
    }

    fn parseWord(self: *Parser) ![]const u8 {
        const start = self.pos;
        while (!self.atEnd()) {
            const byte = self.source[self.pos];
            if (!((byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '_')) break;
            self.advance();
        }
        if (start == self.pos) return self.fail("expected an instruction opcode", .{});
        return self.source[start..self.pos];
    }

    fn parseUnsigned(self: *Parser, comptime T: type) !T {
        const start = self.pos;
        while (!self.atEnd() and isDigit(self.source[self.pos])) self.advance();
        if (start == self.pos) return self.fail("expected an unsigned decimal integer", .{});
        return std.fmt.parseInt(T, self.source[start..self.pos], 10) catch {
            return self.fail("unsigned decimal integer is out of range", .{});
        };
    }

    fn parseSigned(self: *Parser, comptime T: type) !T {
        const start = self.pos;
        _ = self.consume("-");
        const digits = self.pos;
        while (!self.atEnd() and isDigit(self.source[self.pos])) self.advance();
        if (digits == self.pos) return self.fail("expected a signed decimal integer", .{});
        return std.fmt.parseInt(T, self.source[start..self.pos], 10) catch {
            return self.fail("signed decimal integer is out of range", .{});
        };
    }

    fn findGlobal(self: *Parser, name: []const u8) ?ir.GlobalIdx {
        for (self.ctx.?.module.globals.items, 0..) |global, i| {
            if (std.mem.eql(u8, self.ctx.?.module.strings.get(global.name), name)) return @fromBackingInt(@intCast(i));
        }
        return null;
    }

    fn findExtern(self: *Parser, name: []const u8) ?u32 {
        for (self.ctx.?.module.externs.items, 0..) |ext, i| {
            if (std.mem.eql(u8, self.ctx.?.module.strings.get(ext.name), name)) return @intCast(i);
        }
        return null;
    }

    fn currentFunction(self: *Parser) *ir.Function {
        return &self.ctx.?.module.functions.items[self.current_function];
    }

    fn expectNewline(self: *Parser) !void {
        if (self.atEnd() or self.source[self.pos] != '\n') return self.fail("expected a newline", .{});
        self.advance();
    }

    fn expect(self: *Parser, text: []const u8) !void {
        if (!self.consume(text)) return self.fail("expected '{s}'", .{text});
    }

    fn consume(self: *Parser, text: []const u8) bool {
        if (!self.startsWith(text)) return false;
        for (text) |_| self.advance();
        return true;
    }

    fn startsWith(self: *const Parser, text: []const u8) bool {
        return std.mem.startsWith(u8, self.source[self.pos..], text);
    }

    fn atEnd(self: *const Parser) bool {
        return self.pos == self.source.len;
    }

    fn advance(self: *Parser) void {
        const byte = self.source[self.pos];
        self.pos += 1;
        if (byte == '\n') {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
    }

    fn fail(self: *Parser, comptime format: []const u8, args: anytype) ParseError {
        return self.failAt(.syntax, self.line, self.column, format, args);
    }

    fn verificationFailure(self: *Parser, comptime format: []const u8, args: anytype) ParseError {
        return self.failAt(.verification, self.line, self.column, format, args);
    }

    fn failAt(
        self: *Parser,
        kind: Diagnostic.Kind,
        line: usize,
        column: usize,
        comptime format: []const u8,
        args: anytype,
    ) ParseError {
        if (self.diagnostic) |d| d.set(kind, line, column, format, args);
        return if (kind == .syntax) error.MalformedInput else error.VerificationFailed;
    }
};

fn opcodeProducesValue(opcode: ir.Opcode) bool {
    return switch (opcode) {
        .br, .cond_br, .table_switch, .ret, .ret_void, .trap, .store => false,
        else => true,
    };
}

fn isValueOperand(opcode: ir.Opcode, operand: usize) bool {
    return switch (opcode) {
        .iconst, .fconst, .br, .ret_void, .trap, .alloca, .global_addr, .func_addr => false,
        .cond_br, .table_switch => operand == 0,
        .call, .call_ptr, .extern_call => operand > 0,
        .phi => operand % 2 == 0,
        else => true,
    };
}

const OpcodeName = struct { name: []const u8, opcode: ir.Opcode };
const opcode_names = [_]OpcodeName{
    .{ .name = "iconst", .opcode = .iconst },
    .{ .name = "fconst", .opcode = .fconst },
    .{ .name = "add", .opcode = .add },
    .{ .name = "sub", .opcode = .sub },
    .{ .name = "mul", .opcode = .mul },
    .{ .name = "sdiv", .opcode = .sdiv },
    .{ .name = "udiv", .opcode = .udiv },
    .{ .name = "srem", .opcode = .srem },
    .{ .name = "urem", .opcode = .urem },
    .{ .name = "and", .opcode = .and_op },
    .{ .name = "or", .opcode = .or_op },
    .{ .name = "xor", .opcode = .xor_op },
    .{ .name = "shl", .opcode = .shl },
    .{ .name = "shr", .opcode = .shr },
    .{ .name = "fadd", .opcode = .fadd },
    .{ .name = "fsub", .opcode = .fsub },
    .{ .name = "fmul", .opcode = .fmul },
    .{ .name = "fdiv", .opcode = .fdiv },
    .{ .name = "icmp", .opcode = .icmp_eq },
    .{ .name = "fcmp", .opcode = .fcmp_oeq },
    .{ .name = "br", .opcode = .br },
    .{ .name = "cond_br", .opcode = .cond_br },
    .{ .name = "table_switch", .opcode = .table_switch },
    .{ .name = "ret", .opcode = .ret },
    .{ .name = "ret_void", .opcode = .ret_void },
    .{ .name = "trap", .opcode = .trap },
    .{ .name = "call", .opcode = .call },
    .{ .name = "call_ptr", .opcode = .call_ptr },
    .{ .name = "extern_call", .opcode = .extern_call },
    .{ .name = "alloca", .opcode = .alloca },
    .{ .name = "load", .opcode = .load },
    .{ .name = "store", .opcode = .store },
    .{ .name = "ptr_add", .opcode = .ptr_add },
    .{ .name = "malloc", .opcode = .malloc },
    .{ .name = "global_addr", .opcode = .global_addr },
    .{ .name = "func_addr", .opcode = .func_addr },
    .{ .name = "sext", .opcode = .sext },
    .{ .name = "zext", .opcode = .zext },
    .{ .name = "trunc", .opcode = .trunc },
    .{ .name = "fptosi", .opcode = .fptosi },
    .{ .name = "sitofp", .opcode = .sitofp },
    .{ .name = "fptrunc", .opcode = .fptrunc },
    .{ .name = "fpext", .opcode = .fpext },
    .{ .name = "inttoptr", .opcode = .inttoptr },
    .{ .name = "ptrtoint", .opcode = .ptrtoint },
    .{ .name = "bitcast", .opcode = .bitcast },
    .{ .name = "phi", .opcode = .phi },
};

fn opcodeFromName(name: []const u8) ?ir.Opcode {
    for (opcode_names) |entry| {
        if (std.mem.eql(u8, name, entry.name)) return entry.opcode;
    }
    return null;
}

fn opcodeFromPredicate(float: bool, predicate: []const u8) ?ir.Opcode {
    if (float) {
        const opcodes = [_]ir.Opcode{ .fcmp_oeq, .fcmp_one, .fcmp_olt, .fcmp_ole, .fcmp_ogt, .fcmp_oge };
        const names = [_][]const u8{ "oeq", "one", "olt", "ole", "ogt", "oge" };
        for (names, opcodes) |name, opcode| {
            if (std.mem.eql(u8, predicate, name)) return opcode;
        }
    } else {
        const opcodes = [_]ir.Opcode{ .icmp_eq, .icmp_ne, .icmp_slt, .icmp_sle, .icmp_sgt, .icmp_sge, .icmp_ult, .icmp_ule, .icmp_ugt, .icmp_uge };
        const names = [_][]const u8{ "eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge" };
        for (names, opcodes) |name, opcode| {
            if (std.mem.eql(u8, predicate, name)) return opcode;
        }
    }
    return null;
}

fn isDigit(byte: u8) bool {
    return byte >= '0' and byte <= '9';
}

fn isHex(byte: u8) bool {
    return isDigit(byte) or (byte >= 'a' and byte <= 'f');
}

fn isSymbolStart(byte: u8) bool {
    return (byte >= 'a' and byte <= 'z') or (byte >= 'A' and byte <= 'Z') or byte == '_' or byte == '.' or byte == '$';
}

fn isSymbolRest(byte: u8) bool {
    return isSymbolStart(byte) or isDigit(byte) or byte == '-';
}

test "reader rejects malformed input with line and column diagnostics" {
    const cases = [_][]const u8{
        "",
        "wfr_abi 2\ntarget linux_x86_64\n\n",
        "wfr_abi 1\ntarget plan9\n\n",
        "wfr_abi 1\ntarget linux_x86_64\n\nfn @main() {\n",
        "wfr_abi 1\ntarget linux_x86_64\n\ntype %t0 = i64\n\nfn @main() {\n  .return-type %t0\n  .param-count 0\n  bb0:\n    %1 = iconst 0 : %t0\n    ret %0\n}\n\n",
        "wfr_abi 1\ntarget linux_x86_64\n\nglobal @s = string \"unterminated\n",
        "wfr_abi 1\ntarget linux_x86_64\n\ntype %t0 = i64\n\nfn @main() {\n  .return-type %t0\n  .param-count 0\n  bb0:\n    %0 = fconst 0x0 : %t0\n}\n\n",
    };
    for (cases) |source| {
        var diagnostic: Diagnostic = .{};
        try std.testing.expectError(error.MalformedInput, parse(std.testing.allocator, source, &diagnostic));
        try std.testing.expect(diagnostic.line > 0);
        try std.testing.expect(diagnostic.column > 0);
        try std.testing.expect(diagnostic.message.len > 0);
        try std.testing.expectEqual(Diagnostic.Kind.syntax, diagnostic.kind);
    }
}

test "reader reports verification errors separately" {
    const source =
        "wfr_abi 1\n" ++
        "target linux_x86_64\n\n" ++
        "type %t0 = i64\n\n" ++
        "fn @main() {\n" ++
        "  .return-type %t0\n" ++
        "  .param-count 0\n" ++
        "  bb0:\n" ++
        "    %0 = iconst 0 : %t0\n" ++
        "    ret %1\n" ++
        "}\n\n";
    var diagnostic: Diagnostic = .{};
    try std.testing.expectError(error.VerificationFailed, parse(std.testing.allocator, source, &diagnostic));
    try std.testing.expectEqual(Diagnostic.Kind.verification, diagnostic.kind);
    try std.testing.expect(std.mem.indexOf(u8, diagnostic.message, "undefined") != null);
}

test "reader reconstructs and emits the complete documented example" {
    const source =
        "wfr_abi 1\n" ++
        "target linux_x86_64\n\n" ++
        "type %t0 = void\n" ++
        "type %t1 = i32\n\n" ++
        "fn @main() {\n" ++
        "  .return-type %t1\n" ++
        "  .param-count 0\n" ++
        "  bb0:\n" ++
        "    %0 = iconst 42 : %t1\n" ++
        "    ret %0\n" ++
        "}\n\n";

    var diagnostic: Diagnostic = .{};
    const ctx = try parse(std.testing.allocator, source, &diagnostic);
    defer ctx.deinit();
    var buffer: [1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try ctx.print(&writer);
    try std.testing.expectEqualStrings(source, buffer[0..writer.end]);

    const bytes = try emitObject(std.testing.allocator, source, &diagnostic);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualSlices(u8, "ELF", bytes[1..4]);
}

fn expectRoundTrip(ctx: *api.Context) !void {
    const gpa = std.testing.allocator;
    var original_storage: std.ArrayList(u8) = .empty;
    var original_allocating: std.Io.Writer.Allocating = .fromArrayList(gpa, &original_storage);
    try ctx.print(&original_allocating.writer);
    const original = try original_allocating.toOwnedSlice();
    defer gpa.free(original);

    var diagnostic: Diagnostic = .{};
    const parsed = parse(gpa, original, &diagnostic) catch |err| {
        std.debug.print("wfr_abi parse failed at {d}:{d}: {s}\n", .{ diagnostic.line, diagnostic.column, diagnostic.message });
        return err;
    };
    defer parsed.deinit();

    var reprinted_storage: std.ArrayList(u8) = .empty;
    var reprinted_allocating: std.Io.Writer.Allocating = .fromArrayList(gpa, &reprinted_storage);
    try parsed.print(&reprinted_allocating.writer);
    const reprinted = try reprinted_allocating.toOwnedSlice();
    defer gpa.free(reprinted);
    try std.testing.expectEqualStrings(original, reprinted);

    const expected_object = try ctx.emitObject();
    defer gpa.free(expected_object);
    const actual_object = try parsed.emitObject();
    defer gpa.free(actual_object);
    try std.testing.expectEqualSlices(u8, expected_object, actual_object);
}

fn buildReaderRoundTripContext(ctx: *api.Context) !void {
    const void_ty = try ctx.voidType();
    const bool_ty = try ctx.boolType();
    const i64_ty = try ctx.intType(true, 64);
    const u64_ty = try ctx.intType(false, 64);
    const f64_ty = try ctx.floatType(.f64);
    const ptr_ty = try ctx.ptrType(i64_ty);
    const f32_ty = try ctx.floatType(.f32);
    _ = try ctx.floatType(.f16);
    const i32_ty = try ctx.intType(true, 32);
    const signature_ty = try ctx.funcType(i64_ty, &.{i64_ty});
    _ = try ctx.fnValueType(signature_ty);
    _ = try ctx.intType(true, 64); // Duplicate declarations retain their indices.

    const helper = try ctx.addFunction("helper", i64_ty, 1);
    ctx.setCurrentFunction(helper);
    const helper_entry = try ctx.appendBlock();
    ctx.setCurrentBlock(helper_entry);
    _ = try ctx.buildRet(ctx.getParam(0));

    const string_global = try ctx.addStringGlobal("bytes", "A\n\r\t\x00\"\\\x1f\x7f\x80");
    _ = try ctx.addDataGlobal(
        "descriptor",
        &.{ 0, 0, 0, 0, 0, 0, 0, 0 },
        false,
        &.{.{ .offset = 0, .global = string_global }},
    );
    _ = try ctx.addDataGlobal("counter", &.{ 1, 2, 3, 4 }, true, &.{});
    _ = try ctx.addFnArrayGlobal("helpers", &.{helper});

    const arithmetic = try ctx.addFunction("arithmetic", i64_ty, 2);
    ctx.setCurrentFunction(arithmetic);
    const entry = try ctx.appendBlock();
    ctx.setCurrentBlock(entry);
    const a = ctx.getParam(0);
    const b = ctx.getParam(1);
    const integer = try ctx.buildIntConst(i64_ty, -42);
    const float_bits: u64 = 0x7ff8000000000042;
    const float = try ctx.buildFloatConst(f64_ty, @bitCast(float_bits));
    _ = try ctx.buildAdd(i64_ty, a, integer);
    _ = try ctx.buildSub(i64_ty, a, integer);
    _ = try ctx.buildMul(i64_ty, a, integer);
    _ = try ctx.buildSDiv(i64_ty, a, integer);
    _ = try ctx.buildUDiv(i64_ty, a, integer);
    _ = try ctx.buildSRem(i64_ty, a, integer);
    _ = try ctx.buildURem(i64_ty, a, integer);
    _ = try ctx.buildAnd(i64_ty, a, integer);
    _ = try ctx.buildOr(i64_ty, a, integer);
    _ = try ctx.buildXor(i64_ty, a, integer);
    _ = try ctx.buildShl(i64_ty, a, integer);
    _ = try ctx.buildShr(i64_ty, a, integer);
    _ = try ctx.buildFAdd(f64_ty, float, float);
    _ = try ctx.buildFSub(f64_ty, float, float);
    _ = try ctx.buildFMul(f64_ty, float, float);
    _ = try ctx.buildFDiv(f64_ty, float, float);
    inline for (.{
        ir.Opcode.icmp_eq, .icmp_ne,  .icmp_slt, .icmp_sle, .icmp_sgt,
        .icmp_sge,         .icmp_ult, .icmp_ule, .icmp_ugt, .icmp_uge,
    }) |predicate| _ = try ctx.buildIcmp(predicate, bool_ty, a, integer);
    inline for (.{
        ir.Opcode.fcmp_oeq, .fcmp_one, .fcmp_olt,
        .fcmp_ole,          .fcmp_ogt, .fcmp_oge,
    }) |predicate| _ = try ctx.buildFCmp(predicate, f64_ty, float, float);

    const slot = try ctx.buildAlloca(ptr_ty);
    const sized_slot = try ctx.buildAllocaBytes(ptr_ty, 24);
    _ = try ctx.buildStore(i64_ty, slot, integer);
    _ = try ctx.buildLoad(i64_ty, slot);
    _ = try ctx.buildPtrAdd(ptr_ty, sized_slot, integer);
    _ = try ctx.buildMalloc(ptr_ty, integer);
    _ = try ctx.buildGlobalAddr(ptr_ty, string_global);
    _ = try ctx.buildFuncAddr(ptr_ty, helper);
    _ = try ctx.buildCall(helper, i64_ty, &.{integer});
    _ = try ctx.buildCallPtr(i64_ty, b, &.{integer});
    _ = try ctx.buildExternCall("external_len", i64_ty, &.{slot});

    _ = try ctx.buildSext(i64_ty, a);
    _ = try ctx.buildZext(u64_ty, a);
    _ = try ctx.buildTrunc(i32_ty, a);
    _ = try ctx.buildSitofp(f64_ty, a);
    _ = try ctx.buildFptosi(i64_ty, float);
    const narrowed = try ctx.buildFptrunc(f32_ty, float);
    _ = try ctx.buildFpext(f64_ty, narrowed);
    const pointer = try ctx.buildIntToPtr(ptr_ty, a);
    _ = try ctx.buildPtrToInt(u64_ty, pointer);
    _ = try ctx.buildBitcast(u64_ty, float);
    _ = try ctx.buildRet(integer);

    const control = try ctx.addFunction("control", i64_ty, 1);
    ctx.setCurrentFunction(control);
    const control_entry = try ctx.appendBlock();
    const negative = try ctx.appendBlock();
    const positive = try ctx.appendBlock();
    const dispatch = try ctx.appendBlock();
    const case_negative = try ctx.appendBlock();
    const case_zero = try ctx.appendBlock();
    const case_positive = try ctx.appendBlock();
    const merge = try ctx.appendBlock();
    ctx.setCurrentBlock(control_entry);
    const zero = try ctx.buildIntConst(i64_ty, 0);
    const condition = try ctx.buildIcmp(.icmp_sgt, bool_ty, ctx.getParam(0), zero);
    _ = try ctx.buildCondBr(condition, positive, negative);

    ctx.setCurrentBlock(negative);
    const negative_value = try ctx.buildIntConst(i64_ty, -1);
    _ = try ctx.buildBr(dispatch);
    ctx.setCurrentBlock(positive);
    const positive_value = try ctx.buildIntConst(i64_ty, 1);
    _ = try ctx.buildBr(dispatch);
    ctx.setCurrentBlock(dispatch);
    const selected = try ctx.buildPhi(i64_ty, &.{
        .{ .value = negative_value, .block = negative },
        .{ .value = positive_value, .block = positive },
    });
    _ = try ctx.buildTableSwitch(selected, -1, &.{ case_negative, case_zero, case_positive });

    ctx.setCurrentBlock(case_negative);
    const case_negative_value = try ctx.buildIntConst(i64_ty, -10);
    _ = try ctx.buildBr(merge);
    ctx.setCurrentBlock(case_zero);
    const case_zero_value = try ctx.buildIntConst(i64_ty, 0);
    _ = try ctx.buildBr(merge);
    ctx.setCurrentBlock(case_positive);
    const case_positive_value = try ctx.buildIntConst(i64_ty, 10);
    _ = try ctx.buildBr(merge);
    ctx.setCurrentBlock(merge);
    const result = try ctx.buildPhi(i64_ty, &.{
        .{ .value = case_negative_value, .block = case_negative },
        .{ .value = case_zero_value, .block = case_zero },
        .{ .value = case_positive_value, .block = case_positive },
    });
    _ = try ctx.buildRet(result);

    const empty = try ctx.addFunction("empty", void_ty, 0);
    ctx.setCurrentFunction(empty);
    const empty_entry = try ctx.appendBlock();
    ctx.setCurrentBlock(empty_entry);
    _ = try ctx.buildRetVoid();

    const stop = try ctx.addFunction("stop", void_ty, 0);
    ctx.setCurrentFunction(stop);
    const stop_entry = try ctx.appendBlock();
    ctx.setCurrentBlock(stop_entry);
    _ = try ctx.buildTrap();
}

test "reader round trips every IR form and object bytes on ELF" {
    const ctx = try api.Context.init(std.testing.allocator, .linux_x86_64);
    defer ctx.deinit();
    try buildReaderRoundTripContext(ctx);
    try expectRoundTrip(ctx);
}

test "reader round trips every IR form and object bytes on COFF" {
    const ctx = try api.Context.init(std.testing.allocator, .windows_x86_64);
    defer ctx.deinit();
    try buildReaderRoundTripContext(ctx);
    try expectRoundTrip(ctx);
}

test "reader preserves a non-value block in an earlier physical instruction gap" {
    const ctx = try api.Context.init(std.testing.allocator, .linux_x86_64);
    defer ctx.deinit();
    const void_ty = try ctx.voidType();
    const bool_ty = try ctx.boolType();
    const i64_ty = try ctx.intType(true, 64);
    _ = void_ty;

    const function = try ctx.addFunction("main", i64_ty, 1);
    ctx.setCurrentFunction(function);
    const entry = try ctx.appendBlock();
    const success = try ctx.appendBlock();
    const failure = try ctx.appendBlock();
    ctx.setCurrentBlock(entry);
    const zero = try ctx.buildIntConst(i64_ty, 0);
    const condition = try ctx.buildIcmp(.icmp_eq, bool_ty, ctx.getParam(0), zero);
    _ = try ctx.buildCondBr(condition, success, failure);
    ctx.setCurrentBlock(failure);
    _ = try ctx.buildTrap();
    ctx.setCurrentBlock(success);
    const answer = try ctx.buildIntConst(i64_ty, 42);
    _ = try ctx.buildRet(answer);

    try expectRoundTrip(ctx);
}

test "reader verifies phi inputs from later printed predecessor blocks" {
    const ctx = try api.Context.init(std.testing.allocator, .linux_x86_64);
    defer ctx.deinit();
    const bool_ty = try ctx.boolType();
    const i64_ty = try ctx.intType(true, 64);

    const function = try ctx.addFunction("main", i64_ty, 1);
    ctx.setCurrentFunction(function);
    const entry = try ctx.appendBlock();
    const left = try ctx.appendBlock();
    const right = try ctx.appendBlock();
    const merge = try ctx.appendBlock();
    ctx.setCurrentBlock(entry);
    const zero = try ctx.buildIntConst(i64_ty, 0);
    const condition = try ctx.buildIcmp(.icmp_eq, bool_ty, ctx.getParam(0), zero);
    _ = try ctx.buildCondBr(condition, left, right);

    ctx.setCurrentBlock(right);
    const right_value = try ctx.buildIntConst(i64_ty, 7);
    _ = try ctx.buildBr(merge);
    ctx.setCurrentBlock(left);
    const left_value = try ctx.buildIntConst(i64_ty, 42);
    _ = try ctx.buildBr(merge);
    ctx.setCurrentBlock(merge);
    const result = try ctx.buildPhi(i64_ty, &.{
        .{ .value = left_value, .block = left },
        .{ .value = right_value, .block = right },
    });
    _ = try ctx.buildRet(result);

    try expectRoundTrip(ctx);
}
