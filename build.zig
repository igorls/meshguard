const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const wasm_target = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding });
    const wasm = b.addExecutable(.{
        .name = "meshguard",
        .root_module = b.createModule(.{ .root_source_file = b.path("src/meshguard_wasm.zig"), .target = wasm_target, .optimize = optimize, .strip = true }),
    });
    wasm.entry = .disabled;
    wasm.rdynamic = true;
    wasm.export_memory = true;
    wasm.stack_size = 65536;
    wasm.initial_memory = 4 * 65536;
    wasm.max_memory = 4 * 65536;
    const install_wasm = b.addInstallArtifact(wasm, .{});
    b.step("wasm", "Build the browser-compatible portable MeshGuard core").dependOn(&install_wasm.step);
    const wasm_check = b.addSystemCommand(&.{"node"});
    wasm_check.addFileArg(b.path("tests/wasm/smoke.mjs"));
    wasm_check.addArtifactArg(wasm);
    b.step("wasm-test", "Run the portable core in a JavaScript WebAssembly runtime").dependOn(&wasm_check.step);
    if (target.result.cpu.arch == .wasm32) {
        if (target.result.os.tag != .freestanding) @panic("Use wasm32-freestanding for the browser core");
        b.getInstallStep().dependOn(&install_wasm.step);
        return;
    }

    // Detect target OS — works for both native and cross-compilation.
    // target.query.os_tag is null for native builds, so fall back to the
    // resolved target's os.tag.
    const resolved_os = if (target.query.os_tag) |os| os else target.result.os.tag;
    const resolved_abi = if (target.query.abi) |abi| abi else target.result.abi;
    // Android targets use the .android ABI on Linux (64-bit arm64-v8a / x86_64).
    const is_android = resolved_os == .linux and resolved_abi.isAndroid();
    const is_ios = resolved_os == .ios;
    const is_windows = resolved_os == .windows;
    const is_macos = resolved_os == .macos;
    const is_freebsd = resolved_os == .freebsd;
    var ffi_tests_step: ?*std.Build.Step = null;

    // ─── Crypto backend selection (meshguard#102) ───
    // libsodium is an OPTIONAL accelerator (AVX2 ChaCha20-Poly1305 on Linux),
    // not a required dependency. std.crypto is the portable fallback.
    //   auto   → libsodium on native Linux desktop when installed, std.crypto elsewhere
    //   std    → std.crypto everywhere (no libsodium link)
    //   sodium → force libsodium (link must be available for the target)
    const CryptoBackend = enum { auto, std, sodium };
    const crypto_backend_opt = b.option(CryptoBackend, "crypto-backend", "Crypto backend: auto|std|sodium (default auto)");
    // Back-compat alias: -Dno-sodium=true is equivalent to -Dcrypto-backend=std.
    const no_sodium = b.option(bool, "no-sodium", "Alias for -Dcrypto-backend=std") orelse false;

    // Fail fast on contradictory flags rather than silently letting one win.
    if (no_sodium and (crypto_backend_opt orelse .std) == .sodium) {
        std.debug.print("error: -Dno-sodium=true conflicts with -Dcrypto-backend=sodium\n" ++
            "  (-Dno-sodium is an alias for -Dcrypto-backend=std)\n", .{});
        std.process.exit(1);
    }
    const crypto_backend = crypto_backend_opt orelse .auto;

    // libsodium is only auto-selected on native Linux desktop (non-Android) when
    // libsodium is actually available for linking. Everywhere else → std.crypto.
    const use_libsodium = if (no_sodium) false else switch (crypto_backend) {
        .std => false,
        .sodium => true,
        .auto => (resolved_os == .linux and !is_android and hasSystemLibsodium(b, target)),
    };

    // Exposed to source via @import("build_options") so tunnel.zig / main.zig
    // select the same backend the linker is wired for. Without this the source
    // chose the backend from builtin.os.tag alone and ignored the build option.
    const build_options = b.addOptions();
    build_options.addOption(bool, "use_libsodium", use_libsodium);
    const build_options_mod = build_options.createModule();

    // ─── FFI module (for embedding in mobile and desktop apps) ───
    {
        const ffi_mod = b.createModule(.{
            .root_source_file = b.path("src/meshguard_ffi.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .strip = if (is_android) true else null,
        });
        ffi_mod.addImport("build_options", build_options_mod);

        const ffi_lib = b.addLibrary(.{
            .name = "meshguard-ffi",
            .root_module = ffi_mod,
            // iOS requires static linking — apps cannot dlopen user dylibs.
            .linkage = if (is_ios) .static else .dynamic,
        });
        // Ad-hoc signing adds a load command to Intel dylibs. Reserve space so
        // codesign cannot grow the Mach-O header over the first code section.
        if (is_macos) ffi_lib.headerpad_size = 0x1000;
        // Android 15+ devices may use 16 KB pages: align 64-bit LOAD segments
        // to 16 KB, as the NDK does (Google Play requires it for arm64-v8a
        // and x86_64 libraries).
        if (is_android and target.result.ptrBitWidth() == 64) ffi_lib.link_z_max_page_size = 16 * 1024;

        // Link libsodium only when the resolved backend uses it (Linux desktop).
        // Otherwise the Zig std.crypto software path is used (no link needed).
        if (use_libsodium) {
            ffi_mod.linkSystemLibrary("sodium", .{});
        }
        // Windows: Winsock2 for the UDP socket (meshguard-ffi.dll).
        if (is_windows) {
            ffi_mod.linkSystemLibrary("ws2_32", .{});
        }

        const install_ffi = b.addInstallArtifact(ffi_lib, .{});
        b.getInstallStep().dependOn(&install_ffi.step);
        const ffi_step = b.step("ffi", "Build the C ABI embedding library");
        ffi_step.dependOn(&install_ffi.step);

        // macOS, Linux and FreeBSD embedders may either load the shared library
        // or link the C ABI statically. libmeshguard.a below exposes the Zig
        // module, not these C entry points.
        if (is_macos or is_freebsd or (resolved_os == .linux and !is_android)) {
            const ffi_static = b.addLibrary(.{
                .name = "meshguard-ffi",
                .root_module = ffi_mod,
                .linkage = .static,
            });
            const install_ffi_static = b.addInstallArtifact(ffi_static, .{});
            b.getInstallStep().dependOn(&install_ffi_static.step);
            ffi_step.dependOn(&install_ffi_static.step);
        }

        if (!is_android and !is_ios) {
            const ffi_test_mod = b.createModule(.{
                .root_source_file = b.path("src/meshguard_ffi.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            ffi_test_mod.addImport("build_options", build_options_mod);

            const ffi_tests = b.addTest(.{
                .root_module = ffi_test_mod,
            });
            if (use_libsodium) {
                ffi_test_mod.linkSystemLibrary("sodium", .{});
            }
            if (is_windows) {
                ffi_test_mod.linkSystemLibrary("ws2_32", .{});
            }

            const run_ffi_tests = b.addRunArtifact(ffi_tests);
            ffi_tests_step = &run_ffi_tests.step;
        }
    }

    // ─── Targets below only build for native (not Android/iOS) ───
    if (!is_android and !is_ios) {
        // ─── Root modules ───
        const exe_mod = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        exe_mod.addImport("build_options", build_options_mod);

        const lib_mod = b.createModule(.{
            .root_source_file = b.path("src/lib.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        lib_mod.addImport("build_options", build_options_mod);

        // ─── Main executable ───
        const exe = b.addExecutable(.{
            .name = "meshguard",
            .root_module = exe_mod,
        });
        // Link libsodium only when the resolved backend uses it (Linux desktop,
        // AVX2 ChaCha20-Poly1305 assembly). std.crypto everywhere else.
        if (use_libsodium) {
            exe_mod.linkSystemLibrary("sodium", .{});
        }
        // On Windows, link ws2_32 for Winsock2 sockets
        if (is_windows) {
            exe_mod.linkSystemLibrary("ws2_32", .{});
        }
        b.installArtifact(exe);

        // On Windows, bundle wintun.dll alongside meshguard.exe
        if (is_windows) {
            b.installBinFile("deps/wintun/wintun.dll", "wintun.dll");
        }

        // ─── WG interop test binary (Linux only — requires kernel WG) ───
        if (!is_windows and !is_macos and !is_freebsd) {
            const interop_mod = b.createModule(.{
                .root_source_file = b.path("src/wg_interop.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            interop_mod.addImport("build_options", build_options_mod);
            const interop_exe = b.addExecutable(.{
                .name = "wg-interop-test",
                .root_module = interop_mod,
            });
            if (use_libsodium) {
                interop_mod.linkSystemLibrary("sodium", .{});
            }
            b.installArtifact(interop_exe);
        }

        // ─── Relay load generator (Linux only — epoll) ───
        if (resolved_os == .linux and !is_android) {
            const loadgen_mod = b.createModule(.{
                .root_source_file = b.path("bench/relay-load/loadgen.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            loadgen_mod.addImport("meshguard", lib_mod);
            const loadgen = b.addExecutable(.{ .name = "relay-loadgen", .root_module = loadgen_mod });
            if (use_libsodium) loadgen_mod.linkSystemLibrary("sodium", .{});
            const install_loadgen = b.addInstallArtifact(loadgen, .{});
            b.step("relay-loadgen", "Build the relay load generator (bench/relay-load)").dependOn(&install_loadgen.step);
        }

        // ─── WireGuard lock contention benchmark ───
        {
            const wg_bench_mod = b.createModule(.{
                .root_source_file = b.path("bench/wg-lock-bench.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            wg_bench_mod.addImport("meshguard", lib_mod);
            if (use_libsodium) wg_bench_mod.linkSystemLibrary("sodium", .{});
            if (is_windows) wg_bench_mod.linkSystemLibrary("ws2_32", .{});
            const wg_bench = b.addExecutable(.{ .name = "wg-lock-bench", .root_module = wg_bench_mod });
            const run_wg_bench = b.addRunArtifact(wg_bench);
            run_wg_bench.stdio = .inherit;
            b.step("wg-lock-bench", "Run the concurrent WireGuard lock contention benchmark").dependOn(&run_wg_bench.step);
        }

        // ─── Certificate fixtures for cross-implementation tests ───
        {
            const fixtures_mod = b.createModule(.{
                .root_source_file = b.path("scripts/pass-fixtures.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            fixtures_mod.addImport("meshguard", lib_mod);
            if (use_libsodium) fixtures_mod.linkSystemLibrary("sodium", .{});
            if (is_windows) fixtures_mod.linkSystemLibrary("ws2_32", .{});
            const fixtures = b.addExecutable(.{ .name = "pass-fixtures", .root_module = fixtures_mod });
            const run_fixtures = b.addRunArtifact(fixtures);
            run_fixtures.stdio = .inherit;
            b.step("pass-fixtures", "Print certificate fixtures (src/identity/testdata/passes.json)").dependOn(&run_fixtures.step);
        }

        // ─── Run step ───
        const run_cmd = b.addRunArtifact(exe);
        run_cmd.step.dependOn(b.getInstallStep());
        run_cmd.addPassthruArgs();
        const run_step = b.step("run", "Run meshguard");
        run_step.dependOn(&run_cmd.step);

        // ─── Static library (for embedding) ───
        const lib = b.addLibrary(.{
            .name = "meshguard",
            .root_module = lib_mod,
            .linkage = .static,
        });
        b.installArtifact(lib);

        // ─── Unit tests ───
        const test_mod = b.createModule(.{
            .root_source_file = b.path("src/lib.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        test_mod.addImport("build_options", build_options_mod);

        const unit_tests = b.addTest(.{
            .root_module = test_mod,
        });
        if (use_libsodium) {
            test_mod.linkSystemLibrary("sodium", .{});
        }
        if (is_windows) {
            test_mod.linkSystemLibrary("ws2_32", .{});
        }
        const run_unit_tests = b.addRunArtifact(unit_tests);
        const test_step = b.step("test", "Run unit tests");
        test_step.dependOn(&run_unit_tests.step);
        if (ffi_tests_step) |step| {
            test_step.dependOn(step);
        }

        const exe_test_mod = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        exe_test_mod.addImport("build_options", build_options_mod);
        if (use_libsodium) {
            exe_test_mod.linkSystemLibrary("sodium", .{});
        }
        if (is_windows) {
            exe_test_mod.linkSystemLibrary("ws2_32", .{});
        }
        const exe_tests = b.addTest(.{
            .root_module = exe_test_mod,
        });
        const run_exe_tests = b.addRunArtifact(exe_tests);
        test_step.dependOn(&run_exe_tests.step);
    }
}

/// Probes whether libsodium development libraries (`libsodium.so` / `libsodium.a`
/// or `pkg-config --exists libsodium`) are available on a native Linux host so
/// `-Dcrypto-backend=auto` falls back cleanly to `std.crypto` when absent.
fn hasSystemLibsodium(b: *std.Build, target: std.Build.ResolvedTarget) bool {
    if (b.graph.host.result.os.tag != .linux or !target.query.isNative()) return false;
    b.graph.poisonCache();
    const io = b.graph.io;

    for (b.graph.search_prefixes.items) |prefix| {
        for ([_][]const u8{ "lib", "lib64" }) |subdir| {
            for ([_][]const u8{ "libsodium.so", "libsodium.a" }) |name| {
                const candidate = b.pathJoin(&.{ prefix, subdir, name });
                if (std.Io.Dir.accessAbsolute(io, candidate, .{})) |_| return true else |_| {}
            }
        }
    }

    const base_dirs = [_][]const u8{
        "/usr/local/lib",
        "/usr/lib64",
        "/lib64",
        "/usr/lib",
        "/lib",
    };
    for (base_dirs) |dir| {
        for ([_][]const u8{ "libsodium.so", "libsodium.a" }) |name| {
            const candidate = b.pathJoin(&.{ dir, name });
            if (std.Io.Dir.accessAbsolute(io, candidate, .{})) |_| return true else |_| {}
        }
    }

    const multiarch_dir: ?[]const u8 = switch (target.result.cpu.arch) {
        .x86_64 => "x86_64-linux-gnu",
        .aarch64 => "aarch64-linux-gnu",
        .arm => "arm-linux-gnueabihf",
        .riscv64 => "riscv64-linux-gnu",
        else => null,
    };
    if (multiarch_dir) |arch_dir| {
        for ([_][]const u8{ "/usr/lib", "/lib" }) |root| {
            for ([_][]const u8{ "libsodium.so", "libsodium.a" }) |name| {
                const candidate = b.pathJoin(&.{ root, arch_dir, name });
                if (std.Io.Dir.accessAbsolute(io, candidate, .{})) |_| return true else |_| {}
            }
        }
    }

    var exit_code: u8 = 0;
    if (b.runAllowFail(&.{ "pkg-config", "--exists", "libsodium" }, &exit_code, .ignore)) |_| {
        return true;
    } else |_| {}

    return false;
}
