//! Ferro ELF64 executable writer (Linux).
const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const ferro_types = @import("ferro_types.zig");
const MergedImage = ferro_types.MergedImage;
const ferro_reader = @import("ferro_reader.zig");
const readU32 = ferro_reader.readU32;
const readU64 = ferro_reader.readU64;

// ============================================================================
// ELF64 executable writer (Linux)
// ============================================================================

const ElfIdent = packed struct {
    magic0: u8 = 0x7f,
    magic1: u8 = 'E',
    magic2: u8 = 'L',
    magic3: u8 = 'F',
    class: u8 = 2,
    data: u8 = 1,
    version: u8 = 1,
    os_abi: u8 = 0,
    abi_version: u8 = 0,
    pad0: u8 = 0,
    pad1: u8 = 0,
    pad2: u8 = 0,
    pad3: u8 = 0,
    pad4: u8 = 0,
    pad5: u8 = 0,
    pad6: u8 = 0,
};

const Elf64EhdrExec = packed struct {
    e_ident: ElfIdent,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
};
comptime {
    _ = @sizeOf(Elf64EhdrExec) == 64;
}

const Elf64Phdr = packed struct {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
};
comptime {
    _ = @sizeOf(Elf64Phdr) == 56;
}

const EtExec: u16 = 2;
const PtLoad: u32 = 1;
const PtTls: u32 = 7;
const PfR: u32 = 0x4;
const PfW: u32 = 0x2;
const PfX: u32 = 0x1;

/// The Linux user-space entry point is `_start`, which Ferro synthesizes to
/// call `_main` (the symbol Tungsten names as program entry). Deeply recursive
/// Wolframite programs (the resolver, semantic checks) outrun the default
/// 8 MiB process stack, so `_start` first maps a large scratch stack and
/// switches to it; when the mapping fails it falls back to the kernel-provided
/// stack. `_start` runs:
///
///     mmap(0, 256 MiB, PROT_READ|WRITE, MAP_PRIVATE|ANONYMOUS, -1, 0)
///     if ok: rsp = base + size - 256 (16-aligned)
///     call _main          ; rel32 relocation against _main's merged address
///     mov edi, eax        ; exit code = _main's return value
///     mov eax, 60         ; sys_exit
///     syscall
///
/// The `call _main` displacement is computed at write time against the stub's
/// own address, so no external shim assembly is needed.
pub const linux_stack_mib: u64 = 256;

/// Byte size of the synthesized `_start` stub (mirrors buildLinuxStartStub).
pub fn linuxEntryStubSize(has_tls: bool) u64 {
    return if (has_tls) 98 else 78;
}

pub fn buildLinuxStartStub(gpa: Allocator, main_addr: u64, stub_addr: u64) ![]u8 {
    var stub = try gpa.alloc(u8, 78);
    // mov rax, 9 (mmap)
    stub[0] = 0x48;
    stub[1] = 0xc7;
    stub[2] = 0xc0;
    stub[3] = 0x09;
    stub[4] = 0x00;
    stub[5] = 0x00;
    stub[6] = 0x00;
    // mov rdi, 0 (addr: kernel picks)
    stub[7] = 0x48;
    stub[8] = 0xc7;
    stub[9] = 0xc7;
    stub[10] = 0x00;
    stub[11] = 0x00;
    stub[12] = 0x00;
    stub[13] = 0x00;
    // movabs rsi, 256 MiB (length)
    stub[14] = 0x48;
    stub[15] = 0xbe;
    const len_bytes = std.mem.asBytes(&linux_stack_mib_bytes);
    for (0..8) |i| stub[16 + i] = len_bytes[i];
    // mov edx, 3 (PROT_READ | PROT_WRITE)
    stub[24] = 0xba;
    stub[25] = 0x03;
    stub[26] = 0x00;
    stub[27] = 0x00;
    stub[28] = 0x00;
    // mov r10, 0x22 (MAP_PRIVATE | MAP_ANONYMOUS)
    stub[29] = 0x49;
    stub[30] = 0xc7;
    stub[31] = 0xc2;
    stub[32] = 0x22;
    stub[33] = 0x00;
    stub[34] = 0x00;
    stub[35] = 0x00;
    // mov r8, -1 (fd)
    stub[36] = 0x49;
    stub[37] = 0xc7;
    stub[38] = 0xc0;
    stub[39] = 0xff;
    stub[40] = 0xff;
    stub[41] = 0xff;
    stub[42] = 0xff;
    // xor r9, r9 (offset)
    stub[43] = 0x4d;
    stub[44] = 0x31;
    stub[45] = 0xc9;
    // syscall
    stub[46] = 0x0f;
    stub[47] = 0x05;
    // cmp rax, 0xfffff000 (mmap error range)
    stub[48] = 0x48;
    stub[49] = 0x3d;
    stub[50] = 0x00;
    stub[51] = 0xf0;
    stub[52] = 0xff;
    stub[53] = 0xff;
    // jae +8: on failure keep the kernel-provided stack
    stub[54] = 0x73;
    stub[55] = 0x08;
    // lea rsp, [rax + 0x0fffff00] — top of the new stack, 16-aligned
    stub[56] = 0x48;
    stub[57] = 0x8d;
    stub[58] = 0xa0;
    stub[59] = 0x00;
    stub[60] = 0xff;
    stub[61] = 0xff;
    stub[62] = 0x0f;
    stub[63] = 0x90; // nop
    // call _main (E8 disp32)
    stub[64] = 0xe8;
    const disp: i64 = @as(i64, @bitCast(main_addr)) - @as(i64, @bitCast(stub_addr + 64)) - 5;
    const disp_bytes = std.mem.asBytes(&disp);
    for (0..4) |i| stub[65 + i] = disp_bytes[i];
    stub[69] = 0x89; // mov edi, eax
    stub[70] = 0xc7;
    stub[71] = 0xb8; // mov eax, 60
    stub[72] = 0x3c;
    stub[73] = 0x00;
    stub[74] = 0x00;
    stub[75] = 0x00;
    stub[76] = 0x0f; // syscall
    stub[77] = 0x05;
    return stub;
}

const linux_stack_mib_bytes: [8]u8 = blk: {
    var bytes: [8]u8 = undefined;
    const value: u64 = linux_stack_mib * 1024 * 1024;
    for (0..8) |i| bytes[i] = @truncate(value >> @intCast(8 * i));
    break :blk bytes;
};

/// TLS-aware `_start`: initialize the thread pointer from this executable's
/// program headers (on the kernel-provided stack), then map and switch to the
/// large scratch stack before calling `_main`.
fn buildLinuxTlsStartStub(
    gpa: Allocator,
    main_addr: u64,
    init_tls_addr: u64,
    stub_addr: u64,
    phdr_vaddr: u64,
    phdr_count: u16,
) ![]u8 {
    var stub = try gpa.alloc(u8, 98);
    // movabs rdi, phdr_vaddr
    stub[0] = 0x48;
    stub[1] = 0xbf;
    const phdr_bytes = std.mem.asBytes(&phdr_vaddr);
    for (0..8) |i| stub[2 + i] = phdr_bytes[i];
    // mov esi, phdr_count
    stub[10] = 0xbe;
    const count_bytes = std.mem.asBytes(&phdr_count);
    stub[11] = count_bytes[0];
    stub[12] = count_bytes[1];
    stub[13] = 0;
    stub[14] = 0;
    // call init_tls (on the kernel-provided stack)
    stub[15] = 0xe8;
    const init_disp: i64 = @as(i64, @bitCast(init_tls_addr)) - @as(i64, @bitCast(stub_addr + 15)) - 5;
    const init_disp_i32: i32 = @intCast(init_disp);
    const init_disp_bytes = std.mem.asBytes(&init_disp_i32);
    for (0..4) |i| stub[16 + i] = init_disp_bytes[i];

    // mmap(0, 256 MiB, RW, PRIVATE|ANONYMOUS, -1, 0)
    stub[20] = 0x48;
    stub[21] = 0xc7;
    stub[22] = 0xc0;
    stub[23] = 0x09;
    stub[24] = 0x00;
    stub[25] = 0x00;
    stub[26] = 0x00;
    stub[27] = 0x48;
    stub[28] = 0xc7;
    stub[29] = 0xc7;
    stub[30] = 0x00;
    stub[31] = 0x00;
    stub[32] = 0x00;
    stub[33] = 0x00;
    stub[34] = 0x48;
    stub[35] = 0xbe;
    const len_bytes = std.mem.asBytes(&linux_stack_mib_bytes);
    for (0..8) |i| stub[36 + i] = len_bytes[i];
    stub[44] = 0xba;
    stub[45] = 0x03;
    stub[46] = 0x00;
    stub[47] = 0x00;
    stub[48] = 0x00;
    stub[49] = 0x49;
    stub[50] = 0xc7;
    stub[51] = 0xc2;
    stub[52] = 0x22;
    stub[53] = 0x00;
    stub[54] = 0x00;
    stub[55] = 0x00;
    stub[56] = 0x49;
    stub[57] = 0xc7;
    stub[58] = 0xc0;
    stub[59] = 0xff;
    stub[60] = 0xff;
    stub[61] = 0xff;
    stub[62] = 0xff;
    stub[63] = 0x4d;
    stub[64] = 0x31;
    stub[65] = 0xc9;
    stub[66] = 0x0f;
    stub[67] = 0x05;
    // cmp rax, 0xfffff000
    stub[68] = 0x48;
    stub[69] = 0x3d;
    stub[70] = 0x00;
    stub[71] = 0xf0;
    stub[72] = 0xff;
    stub[73] = 0xff;
    // jae +8: on failure keep the kernel-provided stack
    stub[74] = 0x73;
    stub[75] = 0x08;
    // lea rsp, [rax + 0x0fffff00]
    stub[76] = 0x48;
    stub[77] = 0x8d;
    stub[78] = 0xa0;
    stub[79] = 0x00;
    stub[80] = 0xff;
    stub[81] = 0xff;
    stub[82] = 0x0f;
    stub[83] = 0x90; // nop
    // call _main
    stub[84] = 0xe8;
    const main_disp: i64 = @as(i64, @bitCast(main_addr)) - @as(i64, @bitCast(stub_addr + 84)) - 5;
    const main_disp_i32: i32 = @intCast(main_disp);
    const main_disp_bytes = std.mem.asBytes(&main_disp_i32);
    for (0..4) |i| stub[85 + i] = main_disp_bytes[i];
    stub[89] = 0x89;
    stub[90] = 0xc7;
    stub[91] = 0xb8;
    stub[92] = 0x3c;
    stub[93] = 0;
    stub[94] = 0;
    stub[95] = 0;
    stub[96] = 0x0f;
    stub[97] = 0x05;
    return stub;
}

/// Write an ELF executable (ET_EXEC) whose entry `_start` calls `_main`.
///
/// Layout: ELF header (64) + 2x PT_LOAD program headers (.text R/X, .data R/W)
/// + .text content (with `_start` appended) + .data content.
///
/// `entry_symbol_addr` is the merged-image address of `_main` (from
/// `MergedImage.symbols`); `_start` is placed at the end of merged `.text`.
pub fn writeExecutableElf(
    image: *MergedImage,
    entry_symbol_addr: u64,
    gpa: Allocator,
) ![]u8 {
    const text = image.text;
    const data = image.data;
    const text_size = @as(u64, @intCast(text.len));
    const data_size = @as(u64, @intCast(data.len));

    // `_start` lives at the end of merged `.text`. TLS-aware images get two
    // extra headers (a PT_LOAD for the template and PT_TLS itself) and call
    // the runtime initializer before `_main`.
    const emit_tls = image.tls.len > 0 or image.tls_zero_fill_size > 0;
    const ehdr_size: u64 = 64;
    const phdr_count: u64 = if (emit_tls) 4 else 2;
    const phdr_size: u64 = 56 * phdr_count;
    const header_size: u64 = ehdr_size + phdr_size;
    const image_base: u64 = 0x400000;
    const text_vaddr: u64 = image_base + header_size;
    const start_offset = text_size;
    const stub = if (emit_tls) blk: {
        const init_tls = image.symbols.get("wfr_std_init_tls") orelse return error.UndefinedSymbol;
        break :blk try buildLinuxTlsStartStub(
            gpa,
            entry_symbol_addr,
            init_tls.value,
            start_offset,
            image_base + ehdr_size,
            @intCast(phdr_count),
        );
    } else try buildLinuxStartStub(gpa, entry_symbol_addr, start_offset);
    defer gpa.free(stub);

    const full_text_size = text_size + stub.len;
    var full_text = try gpa.alloc(u8, full_text_size);
    defer gpa.free(full_text);
    for (text, 0..text.len) |b, i| full_text[i] = b;
    for (stub, 0..stub.len) |b, i| full_text[text_size + i] = b;

    const text_file_off = header_size;
    const unaligned_data_file_off = text_file_off + full_text_size;
    const data_file_off = (unaligned_data_file_off + 0xFFF) & ~@as(u64, 0xFFF);
    const data_vaddr = image_base + data_file_off;
    const tls_file_off = if (emit_tls) (data_file_off + data_size + 0xFFF) & ~@as(u64, 0xFFF) else data_file_off + data_size;
    const tls_vaddr = image_base + tls_file_off;
    const total_size = tls_file_off + image.tls.len;

    var buf = try gpa.alloc(u8, total_size);
    @memset(buf, 0);
    var pos: u64 = 0;

    // ---- ELF header ----
    const ehdr = Elf64EhdrExec{
        .e_ident = .{},
        .e_type = EtExec,
        .e_machine = 62, // EM_X86_64
        .e_version = 1,
        .e_entry = text_vaddr + start_offset,
        .e_phoff = ehdr_size,
        .e_shoff = 0, // no section headers
        .e_flags = 0,
        .e_ehsize = 64,
        .e_phentsize = 56,
        .e_phnum = @intCast(phdr_count),
        .e_shentsize = 64,
        .e_shnum = 0,
        .e_shstrndx = 0,
    };
    const ehdr_bytes = std.mem.asBytes(&ehdr);
    for (0..ehdr_bytes.len) |i| {
        buf[pos + @as(u64, i)] = ehdr_bytes[i];
    }
    pos += ehdr_size;

    // ---- Program headers ----
    // PT_LOAD .text: R+X
    {
        const ph = Elf64Phdr{
            .p_type = PtLoad,
            .p_flags = PfR | PfX,
            // TLS startup reads the program headers at image_base + 64, so
            // this segment must include them rather than starting at .text.
            .p_offset = if (emit_tls) 0 else text_file_off,
            .p_vaddr = if (emit_tls) image_base else text_vaddr,
            .p_paddr = if (emit_tls) image_base else text_vaddr,
            .p_filesz = if (emit_tls) text_file_off + full_text_size else full_text_size,
            .p_memsz = if (emit_tls) text_file_off + full_text_size else full_text_size,
            .p_align = 0x1000,
        };
        const ph_bytes = std.mem.asBytes(&ph);
        for (0..ph_bytes.len) |i| {
            buf[pos + @as(u64, i)] = ph_bytes[i];
        }
        pos += 56;
    }
    // PT_LOAD .data: R+W (includes .bss in memsz)
    {
        const ph = Elf64Phdr{
            .p_type = PtLoad,
            .p_flags = PfR | PfW,
            .p_offset = data_file_off,
            .p_vaddr = data_vaddr,
            .p_paddr = data_vaddr,
            .p_filesz = data_size,
            .p_memsz = data_size + image.bss_size,
            .p_align = 0x1000,
        };
        const ph_bytes = std.mem.asBytes(&ph);
        for (0..ph_bytes.len) |i| {
            buf[pos + @as(u64, i)] = ph_bytes[i];
        }
        pos += 56;
    }
    if (emit_tls) {
        // The initialization template is mapped read-only; prepareArea copies
        // it into each thread's writable TLS block.
        const tls_load = Elf64Phdr{
            .p_type = PtLoad,
            .p_flags = PfR,
            .p_offset = tls_file_off,
            .p_vaddr = tls_vaddr,
            .p_paddr = tls_vaddr,
            .p_filesz = image.tls.len,
            // Only the initialized template is mapped. The zero-fill tail is
            // per-thread state described by PT_TLS below, not read-only file
            // storage that the kernel must clear during exec.
            .p_memsz = image.tls.len,
            .p_align = 0x1000,
        };
        const tls_load_bytes = std.mem.asBytes(&tls_load);
        for (0..tls_load_bytes.len) |i| buf[pos + @as(u64, i)] = tls_load_bytes[i];
        pos += 56;

        const tls_ph = Elf64Phdr{
            .p_type = PtTls,
            .p_flags = PfR,
            .p_offset = tls_file_off,
            .p_vaddr = tls_vaddr,
            .p_paddr = tls_vaddr,
            .p_filesz = image.tls.len,
            .p_memsz = image.tls.len + image.tls_zero_fill_size,
            .p_align = image.tls_alignment,
        };
        const tls_ph_bytes = std.mem.asBytes(&tls_ph);
        for (0..tls_ph_bytes.len) |i| buf[pos + @as(u64, i)] = tls_ph_bytes[i];
        pos += 56;
    }

    // ---- .text content ----
    for (full_text, 0..full_text.len) |b, i| {
        buf[text_file_off + @as(u64, i)] = b;
    }
    // Patch absolute 32-bit reloc sites in .text: the sites hold merged-image
    // offsets (base 0), the image loads at `text_vaddr`, and there is no
    // relocation processing after load (ET_EXEC, no PIE), so add the base.
    for (image.abs32_sites.items) |site| {
        const off = text_file_off + site;
        const cur = readU32(buf, @intCast(off));
        const patched: u32 = @truncate(@as(u64, cur) + text_vaddr);
        buf[off] = @truncate(patched);
        buf[off + 1] = @truncate(patched >> 8);
        buf[off + 2] = @truncate(patched >> 16);
        buf[off + 3] = @truncate(patched >> 24);
    }
    // ---- .data content ----
    for (data, 0..data.len) |b, i| {
        buf[data_file_off + @as(u64, i)] = b;
    }
    // Patch absolute 64-bit reloc sites in .data. The relocation applier has
    // already included the complete text-to-data gap (entry stub plus any
    // page padding), so only the text segment's VA base remains to be added.
    for (image.addr64_sites.items) |site| {
        const off = data_file_off + site;
        const cur = readU64(buf, @intCast(off));
        const patched = cur + text_vaddr;
        var i: u6 = 0;
        while (i < 8) : (i += 1) {
            buf[off + i] = @truncate(patched >> (i * 8));
        }
    }
    if (emit_tls) {
        for (image.tls, 0..image.tls.len) |b, i| buf[tls_file_off + @as(u64, i)] = b;
    }

    return buf;
}

/// Write the buffer to `exe_path` (no extension on Linux).
pub fn writeExecutableElfToFile(
    io: std.Io,
    exe_path: []const u8,
    buf: []u8,
) !void {
    const permissions: std.Io.File.Permissions = if (builtin.os.tag == .windows) .default_file else @fromBackingInt(0o755);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = exe_path,
        .data = buf,
        .flags = .{ .permissions = permissions },
    });
    // Creation permissions do not change an existing file's mode.
    if (builtin.os.tag != .windows) {
        try std.Io.Dir.cwd().setFilePermissions(io, exe_path, permissions, .{});
    }
}

test "ELF output has executable permissions" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const testing = std.testing;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fs.path.join(gpa, &.{ ".zig-cache", "tmp", tmp.sub_path[0..], "program" });
    defer gpa.free(path);
    var bytes = [_]u8{ 0x7f, 'E', 'L', 'F' };
    try writeExecutableElfToFile(testing.io, path, &bytes);
    const stat = try std.Io.Dir.cwd().statFile(testing.io, path, .{});
    try testing.expect(@backingInt(stat.permissions) & 0o111 != 0);
}

test "ELF writer emits PT_TLS and initializes TLS before main" {
    const testing = std.testing;
    const gpa = testing.allocator;
    var symbols = std.StringHashMap(ferro_types.ResolvedSymbol).init(gpa);
    defer symbols.deinit();
    try symbols.put("_main", .{ .section = ".text", .value = 0 });
    try symbols.put("wfr_std_init_tls", .{ .section = ".text", .value = 0 });

    var text: [1]u8 = .{0xc3};
    var data: [4]u8 = @splat(0);
    var tls: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var image = MergedImage{
        .text = &text,
        .data = &data,
        .bss_size = 0,
        .tls = &tls,
        .tls_zero_fill_size = 8,
        .tls_alignment = 8,
        .symbols = symbols,
        .import_thunks = .empty,
        .import_desc_addr = 0,
        .import_desc_size = 0,
        .abs32_sites = .empty,
        .addr64_sites = .empty,
    };
    const buf = try writeExecutableElf(&image, 0, gpa);
    defer gpa.free(buf);

    try testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, buf[56..58], .little));
    const phdrs = buf[64 .. 64 + 4 * 56];
    try testing.expectEqual(@as(u64, 0), readU64(phdrs, 8)); // headers are mapped
    try testing.expectEqual(PfR | PfX, readU32(phdrs, 4));
    try testing.expectEqual(@as(u64, 0x1000), readU64(phdrs, 56 + 8)); // page-separated data
    try testing.expectEqual(PfR | PfW, readU32(phdrs, 56 + 4));

    const tls_load = phdrs[112..168];
    try testing.expectEqual(PtLoad, readU32(tls_load, 0));
    try testing.expectEqual(PfR, readU32(tls_load, 4));
    try testing.expectEqual(@as(u64, 8), readU64(tls_load, 32));
    try testing.expectEqual(@as(u64, 8), readU64(tls_load, 40));
    const tls_ph = phdrs[168..224];
    try testing.expectEqual(PtTls, readU32(tls_ph, 0));
    try testing.expectEqual(@as(u64, 8), readU64(tls_ph, 32));
    try testing.expectEqual(@as(u64, 16), readU64(tls_ph, 40));
    try testing.expectEqual(@as(u64, 8), readU64(tls_ph, 48));

    const stub = buf[64 + 4 * 56 + text.len ..][0..98];
    try testing.expectEqualSlices(u8, &.{ 0x48, 0xbf, 0x40, 0x00, 0x40, 0x00, 0, 0, 0, 0 }, stub[0..10]);
    try testing.expectEqualSlices(u8, &.{ 0xbe, 4, 0, 0, 0 }, stub[10..15]);
    try testing.expectEqual(@as(u8, 0xe8), stub[15]); // init TLS
    try testing.expectEqualSlices(u8, &.{ 0x48, 0xc7, 0xc0, 0x09, 0x00, 0x00, 0x00 }, stub[20..27]); // mmap
    try testing.expectEqual(@as(u8, 0xe8), stub[84]); // _main
}
