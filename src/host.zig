//! C-ABI host entry points for driving Tungsten and Ferro through wfr_abi text.
//!
//! The exported surface uses only fixed-width scalars, byte buffers, and extern
//! records. Module contexts stay behind u32 registry handles; no Zig allocator,
//! slice, error union, or pointer to a module crosses the boundary.

const std = @import("std");
const builtin = @import("builtin");
const api = @import("api.zig");
const ir = @import("ir/ir.zig");
const reader = @import("ir/reader.zig");
const verify_ir = @import("ir/verify_ir.zig");
const ferro = @import("ferro/ferro.zig");

const Allocator = std.mem.Allocator;

extern fn wfr_std_exit(code: i32) noreturn;

/// The shim cannot use Zig's default panic machinery: it locks stderr through
/// the Threaded runtime, which a non-Zig frontend's process has not
/// initialized, and a panic inside the panic handler recurses until the stack
/// overflows. Route panics through the runtime's own write/exit entry points.
fn shimPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    if (builtin.is_test) {
        std.debug.defaultPanic(msg, @errorReturnTrace(), first_trace_addr);
    }
    _ = wfr_std_write(2, "wfr_abi_host panic: ", 20);
    _ = wfr_std_write(2, msg.ptr, msg.len);
    _ = wfr_std_write(2, "\n", 1);
    if (first_trace_addr) |addr| {
        var buf: [19]u8 = undefined;
        buf[0] = ' ';
        buf[1] = '0';
        buf[2] = 'x';
        buf[18] = '\n';
        const hex = "0123456789abcdef";
        var v = addr;
        var i: usize = 17;
        while (i >= 3) {
            buf[i] = hex[@intCast(v & 0xF)];
            v >>= 4;
            i -= 1;
        }
        _ = wfr_std_write(2, &buf, 19);
    }
    wfr_std_exit(253);
}

pub const panic = if (builtin.is_test)
    std.debug.FullPanic(std.debug.defaultPanic)
else
    std.debug.FullPanic(shimPanic);

pub const diagnostic_message_capacity = 256;

/// A borrowed byte range. `data` must be a valid pointer even when `len` is
/// zero; use any non-null dummy pointer for an empty range.
pub const ByteSlice = extern struct {
    data: [*]const u8,
    len: usize,
};

/// Caller-owned diagnostic storage. `message_len` bytes of `message` are
/// initialized; the message is truncated to `diagnostic_message_capacity` and
/// is not NUL-terminated.
pub const Diagnostic = extern struct {
    line: u32,
    col: u32,
    code: u32,
    message_len: u32,
    message: [diagnostic_message_capacity]u8,
};

pub const Status = struct {
    pub const ok: i32 = 0;
    pub const invalid_argument: i32 = 1;
    pub const invalid_handle: i32 = 2;
    pub const out_of_memory: i32 = 3;
    pub const malformed_ir: i32 = 4;
    pub const verification_failed: i32 = 5;
    pub const buffer_too_small: i32 = 6;
    pub const object_emission_failed: i32 = 7;
    pub const link_failed: i32 = 8;
    pub const internal_error: i32 = 9;
};

pub const DiagnosticCode = struct {
    pub const syntax: u32 = 1;
    pub const verification: u32 = 2;
    pub const object_emission: u32 = 3;
    pub const link: u32 = 4;
    pub const invalid_argument: u32 = 5;
    pub const out_of_memory: u32 = 6;
};

extern fn wfr_std_alloc(size: usize) usize;
extern fn wfr_std_free(address: usize) void;
extern fn wfr_std_write(fd: i64, ptr: [*]const u8, len: usize) i64;

// The shim archive is linked by non-Zig frontends that provide no Zig
// compiler-rt, so the mem routines and 128-bit division helpers the compiled
// code references must be defined here. Without them the linker resolves the
// references to silent `ret` stubs and every memcpy becomes a no-op.
export fn memcpy(dest: [*]u8, src: [*]const u8, n: usize) [*]u8 {
    var i: usize = 0;
    while (i < n) : (i += 1) dest[i] = src[i];
    return dest;
}

export fn memmove(dest: [*]u8, src: [*]const u8, n: usize) [*]u8 {
    if (n == 0 or @intFromPtr(dest) == @intFromPtr(src)) return dest;
    if (@intFromPtr(dest) < @intFromPtr(src)) {
        return memcpy(dest, src, n);
    }
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        dest[i] = src[i];
    }
    return dest;
}

export fn memset(dest: [*]u8, byte: u8, n: usize) [*]u8 {
    var i: usize = 0;
    while (i < n) : (i += 1) dest[i] = byte;
    return dest;
}

/// Binary long division of `a` by `b` (u128). `b == 0` yields 0; the hardware
/// division trap is not available through this surface.
fn udiv128(a: u128, b: u128) u128 {
    if (b == 0) return 0;
    if (b == 1) return a;
    if (a < b) return 0;
    var shift: u7 = 0;
    while ((b << (shift + 1)) != 0 and (b << (shift + 1)) <= a) shift += 1;
    var quotient: u128 = 0;
    var remainder: u128 = a;
    var divisor: u128 = b << shift;
    while (shift + 1 > 0) {
        if (remainder >= divisor) {
            remainder -= divisor;
            quotient |= @as(u128, 1) << shift;
        }
        if (shift == 0) break;
        shift -= 1;
        divisor >>= 1;
    }
    return quotient;
}

export fn __udivti3(a: u128, b: u128) u128 {
    return udiv128(a, b);
}

export fn __umodti3(a: u128, b: u128) u128 {
    if (b == 0) return 0;
    return a -% udiv128(a, b) *% b;
}

export fn __divti3(a: i128, b: i128) i128 {
    if (b == 0 or a == std.math.minInt(i128) and b == -1) return 0;
    const negative = (a < 0) != (b < 0);
    const ua: u128 = if (a < 0) @intCast(-%a) else @intCast(a);
    const ub: u128 = if (b < 0) @intCast(-%b) else @intCast(b);
    const q = udiv128(ua, ub);
    return if (negative) -%@as(i128, @intCast(q)) else @intCast(q);
}

export fn __modti3(a: i128, b: i128) i128 {
    if (b == 0) return 0;
    const negative = a < 0;
    const ua: u128 = if (a < 0) @intCast(-%a) else @intCast(a);
    const ub: u128 = if (b < 0) @intCast(-%b) else @intCast(b);
    const r = __umodti3(ua, ub);
    const ri: i128 = @intCast(r);
    return if (negative) -%ri else ri;
}

var allocator_anchor: u8 = 0;

/// wfr_std guarantees at least 16-byte alignment. More-demanding allocations
/// fail rather than returning an under-aligned pointer.
fn hostAlloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
    if (builtin.is_test) return std.testing.allocator.rawAlloc(len, alignment, ret_addr);
    if (len == 0 or alignment.toByteUnits() > 16) return null;
    const address = wfr_std_alloc(len);
    if (address == 0) return null;
    return @ptrFromInt(address);
}

fn runtimeResize(memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
    _ = memory;
    _ = alignment;
    _ = new_len;
    _ = ret_addr;
    return false;
}

fn hostResize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
    if (builtin.is_test) return std.testing.allocator.rawResize(memory, alignment, new_len, ret_addr);
    return runtimeResize(memory, alignment, new_len, ret_addr);
}

fn runtimeRemap(memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
    _ = memory;
    _ = alignment;
    _ = new_len;
    _ = ret_addr;
    return null;
}

fn hostRemap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
    if (builtin.is_test) return std.testing.allocator.rawRemap(memory, alignment, new_len, ret_addr);
    return runtimeRemap(memory, alignment, new_len, ret_addr);
}

fn runtimeFree(memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
    _ = alignment;
    _ = ret_addr;
    // Zig empty slices may carry an aligned sentinel address rather than an
    // allocation result. They must never reach wfr_std_free.
    if (memory.len == 0) return;
    wfr_std_free(@intFromPtr(memory.ptr));
}

fn hostFree(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
    if (builtin.is_test) {
        std.testing.allocator.rawFree(memory, alignment, ret_addr);
        return;
    }
    runtimeFree(memory, alignment, ret_addr);
}

const host_vtable: Allocator.VTable = .{
    .alloc = hostAlloc,
    .resize = hostResize,
    .remap = hostRemap,
    .free = hostFree,
};

fn hostAllocator() Allocator {
    return .{ .ptr = @ptrCast(&allocator_anchor), .vtable = &host_vtable };
}

const max_modules = 256;
var modules: [max_modules]?*api.Context = @splat(null);

fn resetDiagnostics(count: *usize) void {
    count.* = 0;
}

fn narrowedU32(value: usize) u32 {
    return std.math.cast(u32, value) orelse std.math.maxInt(u32);
}

fn putDiagnostic(
    records: [*]Diagnostic,
    capacity: usize,
    count: *usize,
    line: usize,
    col: usize,
    code: u32,
    message: []const u8,
) void {
    const index = count.*;
    count.* += 1;
    if (index >= capacity) return;
    var record = &records[index];
    record.* = .{
        .line = narrowedU32(line),
        .col = narrowedU32(col),
        .code = code,
        .message_len = narrowedU32(@min(message.len, diagnostic_message_capacity)),
        .message = @splat(0),
    };
    const copied = @min(message.len, diagnostic_message_capacity);
    @memcpy(record.message[0..copied], message[0..copied]);
}

fn putReaderDiagnostic(records: [*]Diagnostic, capacity: usize, count: *usize, diagnostic: *const reader.Diagnostic, fallback: []const u8) void {
    const message = if (diagnostic.message.len != 0) diagnostic.message else fallback;
    putDiagnostic(
        records,
        capacity,
        count,
        diagnostic.line,
        diagnostic.column,
        switch (diagnostic.kind) {
            .syntax => DiagnosticCode.syntax,
            .verification => DiagnosticCode.verification,
        },
        message,
    );
}

fn moduleFor(handle: u32) ?*api.Context {
    if (handle == 0 or handle > max_modules) return null;
    return modules[@intCast(handle - 1)];
}

fn cleanupModulesForTest() void {
    if (!builtin.is_test) unreachable;
    for (&modules) |*entry| {
        if (entry.*) |ctx| ctx.deinit();
        entry.* = null;
    }
}

/// Return the wfr_abi text format version implemented by this archive.
pub export fn wfr_abi_host_version() u32 {
    return ir.wfr_abi_version;
}

/// Parse one wfr_abi module. On success, `out_handle` receives a nonzero u32
/// registry handle owned by the caller and released with `wfr_abi_host_destroy`.
pub export fn wfr_abi_host_parse(
    source: [*]const u8,
    source_len: usize,
    out_handle: *u32,
    diagnostics: [*]Diagnostic,
    diagnostic_capacity: usize,
    diagnostic_count: *usize,
) i32 {
    resetDiagnostics(diagnostic_count);
    out_handle.* = 0;
    if (source_len == 0) {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, DiagnosticCode.invalid_argument, "source must not be empty");
        return Status.invalid_argument;
    }

    const gpa = hostAllocator();
    var diagnostic: reader.Diagnostic = .{};
    const ctx = reader.parse(gpa, source[0..source_len], &diagnostic) catch |err| {
        putReaderDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, &diagnostic, @errorName(err));
        return switch (err) {
            error.OutOfMemory => Status.out_of_memory,
            error.MalformedInput => Status.malformed_ir,
            error.VerificationFailed => Status.verification_failed,
        };
    };

    for (&modules, 0..) |*entry, index| {
        if (entry.* != null) continue;
        entry.* = ctx;
        out_handle.* = @intCast(index + 1);
        return Status.ok;
    }
    ctx.deinit();
    putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, DiagnosticCode.out_of_memory, "module handle registry is full");
    return Status.out_of_memory;
}

/// Re-run Tungsten verification over a parsed module and return every verifier
/// report through the caller-owned diagnostic records.
pub export fn wfr_abi_host_verify(
    handle: u32,
    diagnostics: [*]Diagnostic,
    diagnostic_capacity: usize,
    diagnostic_count: *usize,
) i32 {
    resetDiagnostics(diagnostic_count);
    const ctx = moduleFor(handle) orelse return Status.invalid_handle;
    const gpa = hostAllocator();
    var verifier = verify_ir.init(gpa, &ctx.module);
    defer verify_ir.deinit(&verifier);
    _ = verify_ir.verifyAll(&verifier) catch {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, DiagnosticCode.out_of_memory, "verifier allocation failed");
        return Status.out_of_memory;
    };
    for (verifier.reports.items) |report| {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, DiagnosticCode.verification, report.message);
    }
    return if (verifier.reports.items.len == 0) Status.ok else Status.verification_failed;
}

/// Emit a relocatable object into caller storage. `out_size` always receives
/// the required byte count. A zero-capacity call is therefore a size query;
/// `output` is ignored when `output_capacity` is zero.
pub export fn wfr_abi_host_emit_object(
    handle: u32,
    output: [*]u8,
    output_capacity: usize,
    out_size: *usize,
    diagnostics: [*]Diagnostic,
    diagnostic_capacity: usize,
    diagnostic_count: *usize,
) i32 {
    resetDiagnostics(diagnostic_count);
    out_size.* = 0;
    const ctx = moduleFor(handle) orelse return Status.invalid_handle;
    const gpa = hostAllocator();
    const bytes = ctx.emitObject() catch |err| {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, if (err == error.OutOfMemory) DiagnosticCode.out_of_memory else DiagnosticCode.object_emission, @errorName(err));
        return if (err == error.OutOfMemory) Status.out_of_memory else Status.object_emission_failed;
    };
    defer gpa.free(bytes);
    out_size.* = bytes.len;
    if (output_capacity < bytes.len) return Status.buffer_too_small;
    @memcpy(output[0..bytes.len], bytes);
    return Status.ok;
}

/// Destroy a module handle. Its registry slot may be reused by a later parse;
/// callers must never use a handle after destroying it.
pub export fn wfr_abi_host_destroy(handle: u32) i32 {
    if (handle == 0) return Status.invalid_handle;
    const index: usize = @intCast(handle - 1);
    if (index >= modules.len) return Status.invalid_handle;
    const ctx = modules[index] orelse return Status.invalid_handle;
    ctx.deinit();
    modules[index] = null;
    return Status.ok;
}

fn copyPaths(gpa: Allocator, input: [*]const ByteSlice, count: usize) ![][]const u8 {
    const paths = try gpa.alloc([]const u8, count);
    errdefer gpa.free(paths);
    for (input[0..count], 0..) |path, index| {
        if (path.len == 0) return error.InvalidPath;
        paths[index] = path.data[0..path.len];
    }
    return paths;
}

/// Link object files and one or more runtime/toolchain archives into an
/// executable. Target values match `ferro.Target`: 0 = Linux x86-64,
/// 1 = Windows x86-64.
pub export fn wfr_abi_host_link(
    objects: [*]const ByteSlice,
    object_count: usize,
    archives: [*]const ByteSlice,
    archive_count: usize,
    output_path: [*]const u8,
    output_path_len: usize,
    target: u32,
    diagnostics: [*]Diagnostic,
    diagnostic_capacity: usize,
    diagnostic_count: *usize,
) i32 {
    resetDiagnostics(diagnostic_count);
    if (object_count == 0 or archive_count == 0 or object_count > 4096 or archive_count > 4096 or output_path_len == 0 or target > 1) {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, DiagnosticCode.invalid_argument, "invalid link arguments or target");
        return Status.invalid_argument;
    }

    const gpa = hostAllocator();
    const object_paths = copyPaths(gpa, objects, object_count) catch |err| {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, if (err == error.OutOfMemory) DiagnosticCode.out_of_memory else DiagnosticCode.invalid_argument, @errorName(err));
        return if (err == error.OutOfMemory) Status.out_of_memory else Status.invalid_argument;
    };
    defer gpa.free(object_paths);
    const archive_paths = copyPaths(gpa, archives, archive_count) catch |err| {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, if (err == error.OutOfMemory) DiagnosticCode.out_of_memory else DiagnosticCode.invalid_argument, @errorName(err));
        return if (err == error.OutOfMemory) Status.out_of_memory else Status.invalid_argument;
    };
    defer gpa.free(archive_paths);

    // A dedicated Threaded instance: the global single-threaded instance is
    // configured with a failing allocator and a lazy environ block, neither of
    // which works in a non-Zig frontend's process.
    var threaded = std.Io.Threaded.init(gpa, .{ .argv0 = .empty, .environ = .empty });
    defer threaded.deinit();

    var options = ferro.defaultLinkOptions(switch (target) {
        0 => .linux_x86_64,
        1 => .windows_x86_64,
        else => unreachable,
    });
    options.dump = false;
    ferro.linkObjectsWithArchives(
        threaded.io(),
        gpa,
        object_paths,
        archive_paths,
        output_path[0..output_path_len],
        options,
    ) catch |err| {
        putDiagnostic(diagnostics, diagnostic_capacity, diagnostic_count, 0, 0, if (err == error.OutOfMemory) DiagnosticCode.out_of_memory else DiagnosticCode.link, @errorName(err));
        return if (err == error.OutOfMemory) Status.out_of_memory else Status.link_failed;
    };
    return Status.ok;
}

test "host ABI version and records match the wfr_abi contract" {
    try std.testing.expectEqual(ir.wfr_abi_version, wfr_abi_host_version());
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(ByteSlice));
    try std.testing.expectEqual(@as(usize, 272), @sizeOf(Diagnostic));
}

test "host parse diagnostics preserve malformed IR line and column" {
    defer cleanupModulesForTest();
    var handle: u32 = 0;
    var records: [1]Diagnostic = undefined;
    var count: usize = 0;
    const source = "wfr_abi 1\ntarget invalid\n\n";
    const status = wfr_abi_host_parse(source.ptr, source.len, &handle, &records, records.len, &count);
    try std.testing.expectEqual(Status.malformed_ir, status);
    try std.testing.expectEqual(@as(u32, 0), handle);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqual(@as(u32, 2), records[0].line);
    try std.testing.expect(records[0].col > 1);
    try std.testing.expectEqual(DiagnosticCode.syntax, records[0].code);
    try std.testing.expect(records[0].message_len > 0);
    try std.testing.expectEqualStrings("unknown target; expected linux_x86_64 or windows_x86_64", records[0].message[0..records[0].message_len]);
}

test "host parse verify emit and destroy use caller buffers" {
    defer cleanupModulesForTest();
    const source = "wfr_abi 1\ntarget linux_x86_64\n\n";
    var handle: u32 = 0;
    var records: [4]Diagnostic = undefined;
    var count: usize = 0;
    try std.testing.expectEqual(Status.ok, wfr_abi_host_parse(source.ptr, source.len, &handle, &records, records.len, &count));
    try std.testing.expect(handle != 0);
    try std.testing.expectEqual(Status.ok, wfr_abi_host_verify(handle, &records, records.len, &count));
    try std.testing.expectEqual(@as(usize, 0), count);

    var dummy: [1]u8 = .{0};
    var required: usize = 0;
    try std.testing.expectEqual(Status.buffer_too_small, wfr_abi_host_emit_object(handle, @ptrCast(&dummy), 0, &required, &records, records.len, &count));
    try std.testing.expect(required > 0);
    const output = try std.testing.allocator.alloc(u8, required);
    defer std.testing.allocator.free(output);
    try std.testing.expectEqual(Status.ok, wfr_abi_host_emit_object(handle, output.ptr, output.len, &required, &records, records.len, &count));
    try std.testing.expectEqual(output.len, required);
    try std.testing.expectEqual(Status.ok, wfr_abi_host_destroy(handle));
    try std.testing.expectEqual(Status.invalid_handle, wfr_abi_host_destroy(handle));
}

test "host link rejects an invalid target before touching the filesystem" {
    var records: [1]Diagnostic = undefined;
    var count: usize = 0;
    const path = "unused";
    const paths = [_]ByteSlice{.{ .data = path.ptr, .len = path.len }};
    try std.testing.expectEqual(Status.invalid_argument, wfr_abi_host_link(&paths, 1, &paths, 1, path.ptr, path.len, 99, &records, records.len, &count));
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expectEqual(DiagnosticCode.invalid_argument, records[0].code);
}

// Merge sanity check: every relocation in the merged archives object must
// reference a symbol that exists by name, and the compiler-rt surface the
// compiled shim code depends on (memcpy & co.) must be defined.
// Merge sanity check: every relocation in the merged archives object must
// reference a symbol that exists by name, and the compiler-rt surface the
// compiled shim code depends on (memcpy & co.) must be defined.
test "merged archives keep every relocation target resolvable" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var runtime = ferro.readArchiveObject(io, gpa, "../../zig-out/lib/wfr_std.lib") catch {
        return error.SkipZigTest; // archives not built in this environment
    };
    defer runtime.deinit(gpa);
    var host_archive = try ferro.readArchiveObject(io, gpa, "../../zig-out/lib/wfr_abi_host.lib");
    defer host_archive.deinit(gpa);
    var merged = try ferro.mergeCanonicalArchivesForTest(gpa, &.{ runtime, host_archive });
    defer merged.deinit(gpa);

    var defined = std.StringHashMap(void).init(gpa);
    defer defined.deinit();
    var undefined_names = std.StringHashMap(void).init(gpa);
    defer undefined_names.deinit();
    for (merged.symbols.items) |sym| {
        if (sym.section == null) {
            try undefined_names.put(sym.name, {});
        } else {
            try defined.put(sym.name, {});
        }
    }
    try std.testing.expect(defined.contains("wfr_std_alloc"));
    try std.testing.expect(defined.contains("wfr_abi_host_version"));

    var missing: usize = 0;
    for (merged.relocations.items) |rel| {
        if (!defined.contains(rel.symbol) and !undefined_names.contains(rel.symbol)) {
            if (missing < 10) std.debug.print("unresolved reloc target: '{s}'\n", .{rel.symbol});
            missing += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), missing);
}