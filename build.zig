const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // RocksDB is always linked (required for persistent chain state).
    // Accept -Drocksdb=true/false for CI/Docker compatibility; the flag is
    // informational only — RocksDB is always compiled in.
    _ = b.option(bool, "rocksdb", "Enable RocksDB storage backend (always on; flag accepted for compatibility)") orelse true;

    // libsecp256k1 is required for wallet functionality and BIP324 v2 transport
    // When available, use: zig build -Dsecp256k1=true
    const secp256k1_enabled = b.option(bool, "secp256k1", "Enable libsecp256k1 support (requires libsecp256k1-dev)") orelse false;

    // Path to libsecp256k1 include directory (for ElligatorSwift headers)
    // Default to Bitcoin Core's bundled version, can be overridden
    const secp256k1_include = b.option([]const u8, "secp256k1-include", "Path to libsecp256k1 include directory") orelse "../bitcoin/src/secp256k1/include";

    // libminisketch is used for BIP-330 Erlay set reconciliation
    // When available, use: zig build -Dminisketch=true
    const minisketch_enabled = b.option(bool, "minisketch", "Enable libminisketch support for Erlay (requires libminisketch)") orelse false;

    // Path to libminisketch include directory
    // Default to Bitcoin Core's bundled version
    const minisketch_include = b.option([]const u8, "minisketch-include", "Path to libminisketch include directory") orelse "../bitcoin/src/minisketch/include";

    // libzmq publishing (rawblock / hashblock / rawtx / hashtx / sequence).
    // libzmq.so.5 is shipped by Debian's `libzmq5` runtime package; the C
    // ABI is declared inline in src/zmq.zig so libzmq-dev is NOT required to
    // build. Set -Dzmq=true to actually link the library and let the
    // operator pass --zmqpub<topic>=tcp://...
    const zmq_enabled = b.option(bool, "zmq", "Enable ZMQ publishing (links libzmq at runtime)") orelse false;

    // Create build options module that all modules can import
    const build_options = b.addOptions();
    build_options.addOption(bool, "minisketch_enabled", minisketch_enabled);
    build_options.addOption(bool, "zmq_enabled", zmq_enabled);

    const exe = b.addExecutable(.{
        .name = "clearbit",
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });

    // RocksDB is always linked (required for persistent chain state)
    exe.linkSystemLibrary("rocksdb");

    // Always add secp256k1 include path and link library for @cImport in wallet.zig
    exe.addIncludePath(.{ .cwd_relative = secp256k1_include });
    exe.linkSystemLibrary("secp256k1");
    exe.linkLibC();

    // SHA-NI accelerated SHA-256 transform (x86_64 only). The transform itself
    // is gated at runtime via CPUID; the object always compiles in on x86_64
    // because the intrinsics require -msha / -msse4.1 / -mssse3 at the TU level.
    const shani_cflags = &[_][]const u8{ "-msha", "-msse4.1", "-mssse3", "-O2" };
    if (target.result.cpu.arch == .x86_64) {
        exe.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
    }

    // Link libminisketch if enabled
    if (minisketch_enabled) {
        exe.linkSystemLibrary("minisketch");
        exe.addIncludePath(.{ .cwd_relative = minisketch_include });
        exe.linkLibC();
    }

    // Link libzmq if enabled. We don't need libzmq-dev to build because the
    // ABI is declared inline in src/zmq.zig — only the runtime symbols are
    // needed at link time. On Debian without libzmq-dev, the linker can use
    // `-l:libzmq.so.5` against the runtime SONAME directly. We do that via
    // addObjectFile when `linkSystemLibrary("zmq")` fails (no .so symlink).
    if (zmq_enabled) {
        // Prefer the dev-package symlink if it exists, otherwise fall through
        // to the runtime SONAME. linkSystemLibrary("zmq") would fail at
        // build-graph eval if the .so symlink is missing.
        const zmq_so_path = "/usr/lib/x86_64-linux-gnu/libzmq.so";
        if (std.fs.cwd().access(zmq_so_path, .{})) |_| {
            exe.linkSystemLibrary("zmq");
        } else |_| {
            // libzmq.so.5 is the SONAME shipped by Debian's libzmq5 runtime
            // package. Linking the absolute path works because ld.lld resolves
            // the DT_NEEDED to the SONAME, which the dynamic loader finds at
            // run time via the ld cache.
            exe.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libzmq.so.5" });
        }
        exe.linkLibC();
    }

    // Add build options module to exe
    exe.root_module.addOptions("build_options", build_options);

    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run clearbit");
    run_step.dependOn(&run_cmd.step);

    // Main test step uses tests.zig as root for comprehensive test coverage
    const unit_tests = b.addTest(.{
        // Rooted at the PROJECT ROOT via tests_all.zig, not at src/tests.zig:
        // rooting inside src/ puts the package path there, so wallet.zig's
        // @embedFile("../resources/bip39-english.txt") escapes it and the whole
        // module fails to compile. Same wrapper pattern as the wallet test
        // steps below.
        .root_source_file = b.path("tests_all.zig"),
        .target = target,
        .optimize = optimize,
        // `zig build test -Dtest-filter=<substr>` runs only matching tests
        // (the aggregate suite is ~2,000 tests).
        .filters = b.option([]const []const u8, "test-filter", "Only run unit tests whose name contains this substring") orelse &.{},
    });

    // RocksDB is always linked for tests
    unit_tests.linkSystemLibrary("rocksdb");

    // Link libsecp256k1 for tests (required by crypto.zig)
    unit_tests.linkSystemLibrary("secp256k1");
    unit_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
    unit_tests.linkLibC();

    // SHA-NI C transform (same shim as the main exe) — required by crypto.zig tests.
    if (target.result.cpu.arch == .x86_64) {
        unit_tests.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
    }

    // Link libminisketch for tests if enabled
    if (minisketch_enabled) {
        unit_tests.linkSystemLibrary("minisketch");
        unit_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        unit_tests.linkLibC();
    }

    // Link libzmq for tests if enabled. Same fallback as for the main exe:
    // accept either the dev-package .so symlink or the runtime SONAME.
    if (zmq_enabled) {
        const zmq_so_path_t = "/usr/lib/x86_64-linux-gnu/libzmq.so";
        if (std.fs.cwd().access(zmq_so_path_t, .{})) |_| {
            unit_tests.linkSystemLibrary("zmq");
        } else |_| {
            unit_tests.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libzmq.so.5" });
        }
        unit_tests.linkLibC();
    }

    // Add build options module to tests
    unit_tests.root_module.addOptions("build_options", build_options);

    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    // Only the aggregate unit-test binary (honours -Dtest-filter); `test`
    // also runs ~15 unfiltered per-file suites.
    const unit_only_step = b.step("test-unit", "Run only the aggregate unit tests (honours -Dtest-filter)");
    unit_only_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_unit_tests.step);

    // Operational-parity tests (daemon/PID/SIGHUP/--debug=cat/zmq).
    // Lives at src/tests_ops.zig — links libzmq if -Dzmq=true so the no-op
    // path (default) and the real-bind path can both be exercised.
    {
        const ops_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_ops.zig"),
            .target = target,
            .optimize = optimize,
        });
        ops_tests.linkSystemLibrary("rocksdb");
        ops_tests.linkSystemLibrary("secp256k1");
        ops_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        ops_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            ops_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (zmq_enabled) {
            const zmq_so_path_o = "/usr/lib/x86_64-linux-gnu/libzmq.so";
            if (std.fs.cwd().access(zmq_so_path_o, .{})) |_| {
                ops_tests.linkSystemLibrary("zmq");
            } else |_| {
                ops_tests.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libzmq.so.5" });
            }
        }
        ops_tests.root_module.addOptions("build_options", build_options);
        const run_ops_tests = b.addRunArtifact(ops_tests);
        const ops_test_step = b.step("test-ops", "Run operational-parity tests (daemon/PID/SIGHUP/--debug=cat/zmq)");
        ops_test_step.dependOn(&run_ops_tests.step);
        // Fold into the main `test` step so CI exercises ops parity.
        test_step.dependOn(&run_ops_tests.step);
    }

    // BIP-35 / NODE_BLOOM advertisement tests live in a dedicated test root
    // (tests_bip35.zig) so they can import peer.zig without dragging in the
    // pre-existing eclipse-protection tests in peer.zig (which have drifted
    // from the implementation and are unrelated to BIP-35).
    {
        const bip35_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_bip35.zig"),
            .target = target,
            .optimize = optimize,
        });
        bip35_tests.linkSystemLibrary("rocksdb");
        bip35_tests.linkSystemLibrary("secp256k1");
        bip35_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        bip35_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            bip35_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            bip35_tests.linkSystemLibrary("minisketch");
            bip35_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        bip35_tests.root_module.addOptions("build_options", build_options);

        const run_bip35_tests = b.addRunArtifact(bip35_tests);
        const bip35_test_step = b.step("test-bip35", "Run BIP-35 (mempool) + NODE_BLOOM tests");
        bip35_test_step.dependOn(&run_bip35_tests.step);
        // Also fold into the main `test` step so CI exercises BIP-35.
        test_step.dependOn(&run_bip35_tests.step);
    }

    // AXIS #2: Core-bucketed addrman proof suite (src/addrman.zig). Lives in a
    // dedicated test root (tests_addrman_axis2.zig) so it only pulls in
    // addrman.zig + crypto.zig + types.zig — no rocksdb/zmq/peer.zig drift.
    {
        const addrman_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_addrman_axis2.zig"),
            .target = target,
            .optimize = optimize,
        });
        addrman_tests.linkSystemLibrary("secp256k1");
        addrman_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        addrman_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            addrman_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        addrman_tests.root_module.addOptions("build_options", build_options);

        const run_addrman_tests = b.addRunArtifact(addrman_tests);
        const addrman_test_step = b.step("test-addrman", "Run AXIS #2 Core-bucketed addrman proof suite");
        addrman_test_step.dependOn(&run_addrman_tests.step);
        // Also fold into the main `test` step.
        test_step.dependOn(&run_addrman_tests.step);
    }

    // Competing-fork detection + reorg-trigger tests (CLEARBIT_REORG=1).
    // Filter directly to "tests_reorg_p2p" so the test runner skips the
    // pre-existing peer.zig eclipse-protection tests that have drifted
    // from the implementation (same root cause as the BIP-35 isolation
    // workaround above; without the filter, importing peer.zig pulls
    // those failing tests into our run).  The filter is a substring
    // match against the fully-qualified test name; our tests live in
    // `tests_reorg_p2p.test.<name>`, so the substring matches all of
    // them and nothing in peer.zig.
    {
        const reorg_p2p_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_reorg_p2p.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_reorg_p2p"},
        });
        reorg_p2p_tests.linkSystemLibrary("rocksdb");
        reorg_p2p_tests.linkSystemLibrary("secp256k1");
        reorg_p2p_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        reorg_p2p_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            reorg_p2p_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            reorg_p2p_tests.linkSystemLibrary("minisketch");
            reorg_p2p_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        reorg_p2p_tests.root_module.addOptions("build_options", build_options);

        const run_reorg_p2p_tests = b.addRunArtifact(reorg_p2p_tests);
        const reorg_p2p_test_step = b.step(
            "test-reorg-p2p",
            "Run competing-fork detection + reorg-trigger tests (CLEARBIT_REORG=1)",
        );
        reorg_p2p_test_step.dependOn(&run_reorg_p2p_tests.step);
        // Fold into the main `test` step so CI exercises the trigger.
        test_step.dependOn(&run_reorg_p2p_tests.step);
    }

    // Cross-thread chain-lock reproducers (CB-1/3/4/5/6/8, audit
    // 2026-10-07).  Park hooks are test-only (src/test_hooks.zig).  NOT folded
    // into `test`: on a build without the chain lock some of these crash the
    // binary on purpose (double free / use-after-free) — run them per test
    // with -Dchain-lock-filter.
    {
        const cl_filter = b.option([]const u8, "chain-lock-filter", "Substring filter for test-chain-lock") orelse "tests_chain_lock";
        const chain_lock_tests = b.addTest(.{
            .root_source_file = b.path("tests_chain_lock.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{cl_filter},
        });
        chain_lock_tests.linkSystemLibrary("rocksdb");
        chain_lock_tests.linkSystemLibrary("secp256k1");
        chain_lock_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        chain_lock_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            chain_lock_tests.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
        }
        if (minisketch_enabled) {
            chain_lock_tests.linkSystemLibrary("minisketch");
            chain_lock_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        chain_lock_tests.root_module.addOptions("build_options", build_options);
        const run_chain_lock_tests = b.addRunArtifact(chain_lock_tests);
        run_chain_lock_tests.has_side_effects = true;
        const chain_lock_step = b.step("test-chain-lock", "Run the cross-thread chain-lock reproducers");
        chain_lock_step.dependOn(&run_chain_lock_tests.step);
    }

    // CB-7: dumptxoutset / gettxoutsetinfo must drop connect_mutex for the
    // CF_UTXO walk.  Folded into `test` (the other chain-lock reproducers are
    // not: some of them crash on a build without the chain lock).
    {
        const cb7_tests = b.addTest(.{
            .root_source_file = b.path("tests_chain_lock.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"CB-7"},
        });
        cb7_tests.linkSystemLibrary("rocksdb");
        cb7_tests.linkSystemLibrary("secp256k1");
        cb7_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        cb7_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            cb7_tests.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
        }
        if (minisketch_enabled) {
            cb7_tests.linkSystemLibrary("minisketch");
            cb7_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        cb7_tests.root_module.addOptions("build_options", build_options);
        const run_cb7_tests = b.addRunArtifact(cb7_tests);
        run_cb7_tests.has_side_effects = true;
        const cb7_step = b.step("test-cb7", "CB-7: UTXO walk must not hold connect_mutex");
        cb7_step.dependOn(&run_cb7_tests.step);
        test_step.dependOn(&run_cb7_tests.step);
    }

    // REST handlers must run under the chain lock (cs_main) like every
    // JSON-RPC handler.  Real HTTP against an ephemeral-port server.  Folded
    // into `test`: on a build without the lock these fail on assertions, they
    // do not crash.
    {
        const rest_cl_tests = b.addTest(.{
            .root_source_file = b.path("tests_rest_chain_lock.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_rest_chain_lock"},
        });
        rest_cl_tests.linkSystemLibrary("rocksdb");
        rest_cl_tests.linkSystemLibrary("secp256k1");
        rest_cl_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        rest_cl_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            rest_cl_tests.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
        }
        if (minisketch_enabled) {
            rest_cl_tests.linkSystemLibrary("minisketch");
            rest_cl_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        rest_cl_tests.root_module.addOptions("build_options", build_options);
        const run_rest_cl_tests = b.addRunArtifact(rest_cl_tests);
        run_rest_cl_tests.has_side_effects = true;
        const rest_cl_step = b.step("test-rest-chain-lock", "REST handlers must hold the chain lock");
        rest_cl_step.dependOn(&run_rest_cl_tests.step);
        test_step.dependOn(&run_rest_cl_tests.step);
    }

    // The RPC header read runs against one overall deadline, not only a
    // per-read() timeout: a one-byte-per-second drip must not hold a
    // connection worker forever (audit H5 residual).  Real HTTP against an
    // ephemeral-port server.
    {
        const hdr_dl_tests = b.addTest(.{
            .root_source_file = b.path("tests_rpc_header_deadline.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_rpc_header_deadline"},
        });
        hdr_dl_tests.linkSystemLibrary("rocksdb");
        hdr_dl_tests.linkSystemLibrary("secp256k1");
        hdr_dl_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        hdr_dl_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            hdr_dl_tests.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
        }
        if (minisketch_enabled) {
            hdr_dl_tests.linkSystemLibrary("minisketch");
            hdr_dl_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        hdr_dl_tests.root_module.addOptions("build_options", build_options);
        const run_hdr_dl_tests = b.addRunArtifact(hdr_dl_tests);
        run_hdr_dl_tests.has_side_effects = true;
        const hdr_dl_step = b.step("test-rpc-header-deadline", "RPC header read must have an overall deadline");
        hdr_dl_step.dependOn(&run_hdr_dl_tests.step);
        test_step.dependOn(&run_hdr_dl_tests.step);
    }

    // Reorg disconnect -> spent-coin RESTORE persistence tests.  Dedicated
    // root (imports storage.zig only) with a name-substring filter so it does
    // not drag in drifted inline tests from heavier modules.
    {
        const reorg_restore_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_reorg_restore.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_reorg_restore"},
        });
        reorg_restore_tests.linkSystemLibrary("rocksdb");
        reorg_restore_tests.linkSystemLibrary("secp256k1");
        reorg_restore_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        reorg_restore_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            reorg_restore_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            reorg_restore_tests.linkSystemLibrary("minisketch");
            reorg_restore_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        reorg_restore_tests.root_module.addOptions("build_options", build_options);

        const run_reorg_restore_tests = b.addRunArtifact(reorg_restore_tests);
        const reorg_restore_step = b.step(
            "test-reorg-restore",
            "Run reorg disconnect spent-coin restore persistence tests",
        );
        reorg_restore_step.dependOn(&run_reorg_restore_tests.step);
        test_step.dependOn(&run_reorg_restore_tests.step);
    }

    // Reorg-BACK (B -> A') via the live submitblock side-branch path.
    // Dedicated root so it can import block_template.zig + validation.zig and
    // EXECUTE processSideBranchSubmission -> fireReorgFromSideBranch ->
    // reorgToChain, with a name-substring filter so heavier modules' drifted
    // inline tests are not pulled into the run.
    {
        const reorg_backwalk_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_reorg_backwalk.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_reorg_backwalk"},
        });
        reorg_backwalk_tests.linkSystemLibrary("rocksdb");
        reorg_backwalk_tests.linkSystemLibrary("secp256k1");
        reorg_backwalk_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        reorg_backwalk_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            reorg_backwalk_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            reorg_backwalk_tests.linkSystemLibrary("minisketch");
            reorg_backwalk_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        reorg_backwalk_tests.root_module.addOptions("build_options", build_options);

        const run_reorg_backwalk_tests = b.addRunArtifact(reorg_backwalk_tests);
        const reorg_backwalk_step = b.step(
            "test-reorg-backwalk",
            "Run reorg-back (B->A') live submitblock side-branch tests",
        );
        reorg_backwalk_step.dependOn(&run_reorg_backwalk_tests.step);
        test_step.dependOn(&run_reorg_backwalk_tests.step);
    }

    // Failed-reorg recovery through invalidateblock / reconsiderblock
    // (core-regtest failed_reorg B/C/D/E shapes) on real regtest blocks.
    // Dedicated root + name filter, same layout as test-reorg-backwalk.
    {
        const failed_reorg_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_failed_reorg_recovery.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"failed_reorg_recovery"},
        });
        failed_reorg_tests.linkSystemLibrary("rocksdb");
        failed_reorg_tests.linkSystemLibrary("secp256k1");
        failed_reorg_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        failed_reorg_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            failed_reorg_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            failed_reorg_tests.linkSystemLibrary("minisketch");
            failed_reorg_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        failed_reorg_tests.root_module.addOptions("build_options", build_options);

        const run_failed_reorg_tests = b.addRunArtifact(failed_reorg_tests);
        const failed_reorg_step = b.step(
            "test-failed-reorg-recovery",
            "Run failed-reorg recovery (invalidateblock/reconsiderblock) tests",
        );
        failed_reorg_step.dependOn(&run_failed_reorg_tests.step);
        test_step.dependOn(&run_failed_reorg_tests.step);
    }

    // getchaintips after failed reorgs / round trips / restarts.  Own root
    // and name filter, same layout as test-failed-reorg-recovery.
    {
        const chain_tips_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_chain_tips.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"chain_tips"},
        });
        chain_tips_tests.linkSystemLibrary("rocksdb");
        chain_tips_tests.linkSystemLibrary("secp256k1");
        chain_tips_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        chain_tips_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            chain_tips_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            chain_tips_tests.linkSystemLibrary("minisketch");
            chain_tips_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        chain_tips_tests.root_module.addOptions("build_options", build_options);

        const run_chain_tips_tests = b.addRunArtifact(chain_tips_tests);
        const chain_tips_step = b.step(
            "test-chain-tips",
            "Run getchaintips fork-tip tests",
        );
        chain_tips_step.dependOn(&run_chain_tips_tests.step);
        test_step.dependOn(&run_chain_tips_tests.step);
    }

    // submitblock of a tip child that fails ConnectBlock: indexed as failed
    // (getchaintips "invalid").  Own root and name filter, same layout as
    // test-chain-tips.
    {
        const failed_tip_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_submitblock_failed_tip.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"submitblock_failed_tip"},
        });
        failed_tip_tests.linkSystemLibrary("rocksdb");
        failed_tip_tests.linkSystemLibrary("secp256k1");
        failed_tip_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        failed_tip_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            failed_tip_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            failed_tip_tests.linkSystemLibrary("minisketch");
            failed_tip_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        failed_tip_tests.root_module.addOptions("build_options", build_options);

        const run_failed_tip_tests = b.addRunArtifact(failed_tip_tests);
        const failed_tip_step = b.step(
            "test-submitblock-failed-tip",
            "Run submitblock failed-tip-child (getchaintips invalid) tests",
        );
        failed_tip_step.dependOn(&run_failed_tip_tests.step);
        test_step.dependOn(&run_failed_tip_tests.step);
    }

    // getchaintips headers-only tips (submitheader / P2P headers, across a
    // restart).  Own root and name filter, same layout as test-chain-tips.
    {
        const headers_only_tips_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_headers_only_tips.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"headers_only_tips"},
        });
        headers_only_tips_tests.linkSystemLibrary("rocksdb");
        headers_only_tips_tests.linkSystemLibrary("secp256k1");
        headers_only_tips_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        headers_only_tips_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            headers_only_tips_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            headers_only_tips_tests.linkSystemLibrary("minisketch");
            headers_only_tips_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        headers_only_tips_tests.root_module.addOptions("build_options", build_options);

        const run_headers_only_tips_tests = b.addRunArtifact(headers_only_tips_tests);
        const headers_only_tips_step = b.step(
            "test-headers-only-tips",
            "Run getchaintips headers-only tip tests",
        );
        headers_only_tips_step.dependOn(&run_headers_only_tips_tests.step);
        test_step.dependOn(&run_headers_only_tips_tests.step);
    }

    // Advertised P2P service-flag tests (Peer.localServices()).
    // Dedicated test root so it can import peer.zig and EXECUTE the real
    // localServices() without dragging in the pre-existing (drifted)
    // peer.zig inline tests.  The `.filters` substring matches our test
    // names (`tests_service_flags.test.<name>`) and nothing in peer.zig.
    {
        const service_flags_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_service_flags.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_service_flags"},
        });
        service_flags_tests.linkSystemLibrary("rocksdb");
        service_flags_tests.linkSystemLibrary("secp256k1");
        service_flags_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        service_flags_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            service_flags_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            service_flags_tests.linkSystemLibrary("minisketch");
            service_flags_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        service_flags_tests.root_module.addOptions("build_options", build_options);

        const run_service_flags_tests = b.addRunArtifact(service_flags_tests);
        const service_flags_test_step = b.step(
            "test-service-flags",
            "Run advertised P2P service-flag tests (Peer.localServices())",
        );
        service_flags_test_step.dependOn(&run_service_flags_tests.step);
        // Fold into the main `test` step so CI exercises service flags.
        test_step.dependOn(&run_service_flags_tests.step);
    }

    // Version-handshake Core parity (MIN_PEER_PROTO_VERSION 31800, version-
    // gated feature messages, pre-verack record/ignore) + witness-aware block
    // download and getdata serving. Dedicated root importing peer.zig; the
    // filter keeps only "tests_handshake_parity..." tests so peer.zig's
    // drifted inline tests are not pulled in.
    {
        const hs_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_handshake_parity.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_handshake_parity"},
        });
        hs_tests.linkSystemLibrary("rocksdb");
        hs_tests.linkSystemLibrary("secp256k1");
        hs_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        hs_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            hs_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            hs_tests.linkSystemLibrary("minisketch");
            hs_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        hs_tests.root_module.addOptions("build_options", build_options);

        const run_hs_tests = b.addRunArtifact(hs_tests);
        const hs_test_step = b.step(
            "test-handshake",
            "Run version-handshake Core-parity + witness-aware block download tests",
        );
        hs_test_step.dependOn(&run_hs_tests.step);
        // Fold into the main `test` step.
        test_step.dependOn(&run_hs_tests.step);
    }

    // Self-address advertisement (Core MaybeSendAddr / GetLocalAddrForPeer /
    // -externalip / -discover). Dedicated root importing peer.zig; the filter
    // keeps only tests named "tests_selfadv..." (including localaddr.zig's own
    // table tests, which carry that prefix) so peer.zig's drifted inline
    // tests are not pulled in.
    {
        const selfadv_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_selfadv.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_selfadv"},
        });
        selfadv_tests.linkSystemLibrary("rocksdb");
        selfadv_tests.linkSystemLibrary("secp256k1");
        selfadv_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        selfadv_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            selfadv_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            selfadv_tests.linkSystemLibrary("minisketch");
            selfadv_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        selfadv_tests.root_module.addOptions("build_options", build_options);

        const run_selfadv_tests = b.addRunArtifact(selfadv_tests);
        const selfadv_test_step = b.step(
            "test-selfadv",
            "Run self-address advertisement tests (addr_recv discovery, IBD gate, addr/addrv2 contents)",
        );
        selfadv_test_step.dependOn(&run_selfadv_tests.step);
        // Fold into the main `test` step.
        test_step.dependOn(&run_selfadv_tests.step);
    }

    // Min-chain-work presync gate (evalMinChainWorkGate).  Dedicated test root
    // that imports peer.zig, with a `.filters` substring matching our test
    // names (`tests_minwork_presync.test.<name>`) so peer.zig's own inline
    // tests are not dragged in.  Pins the genesis-IBD divergence: low-work
    // headers must be presync-accepted (Core parity), not banned.
    {
        const minwork_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_minwork_presync.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_minwork_presync"},
        });
        minwork_tests.linkSystemLibrary("rocksdb");
        minwork_tests.linkSystemLibrary("secp256k1");
        minwork_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        minwork_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            minwork_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            minwork_tests.linkSystemLibrary("minisketch");
            minwork_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        minwork_tests.root_module.addOptions("build_options", build_options);

        const run_minwork_tests = b.addRunArtifact(minwork_tests);
        const minwork_test_step = b.step(
            "test-minwork-presync",
            "Run min-chain-work presync gate (genesis-IBD low-work tolerance) tests",
        );
        minwork_test_step.dependOn(&run_minwork_tests.step);
        // Fold into the main `test` step so CI exercises the presync gate.
        test_step.dependOn(&run_minwork_tests.step);
    }

    // W103 — tx relay flow 30-gate fleet audit.
    // Uses a dedicated test root (tests_w103_tx_relay.zig) so it can import
    // peer.zig + mempool.zig without pulling in unrelated peer.zig tests.
    {
        const w103_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w103_tx_relay.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only our W103 tests; exclude drifted peer.zig tests
            // that this root transitively pulls in via the peer import.
            .filters = &[_][]const u8{ "W103", "tests_w103_tx_relay" },
        });
        w103_tests.linkSystemLibrary("rocksdb");
        w103_tests.linkSystemLibrary("secp256k1");
        w103_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w103_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w103_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w103_tests.linkSystemLibrary("minisketch");
            w103_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w103_tests.root_module.addOptions("build_options", build_options);

        const run_w103_tests = b.addRunArtifact(w103_tests);
        const w103_test_step = b.step("test-w103", "Run W103 tx relay flow 30-gate audit tests");
        w103_test_step.dependOn(&run_w103_tests.step);
        // Fold into the main `test` step so CI exercises W103.
        test_step.dependOn(&run_w103_tests.step);
    }

    // W104 — AddrMan 30-gate fleet audit + isRoutable fix.
    // Uses a dedicated test root (tests_w104_addrman.zig) so it can import
    // peer.zig without pulling in unrelated peer.zig tests.
    {
        const w104_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w104_addrman.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only our W104 tests; exclude drifted peer.zig tests
            // that this root transitively pulls in via the peer import.
            .filters = &[_][]const u8{ "w104", "tests_w104_addrman" },
        });
        w104_tests.linkSystemLibrary("rocksdb");
        w104_tests.linkSystemLibrary("secp256k1");
        w104_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w104_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w104_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w104_tests.linkSystemLibrary("minisketch");
            w104_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w104_tests.root_module.addOptions("build_options", build_options);

        const run_w104_tests = b.addRunArtifact(w104_tests);
        const w104_test_step = b.step("test-w104", "Run W104 AddrMan 30-gate audit + isRoutable fix tests");
        w104_test_step.dependOn(&run_w104_tests.step);
        // Fold into the main `test` step so CI exercises W104.
        test_step.dependOn(&run_w104_tests.step);
    }

    // W105 — CCheckQueue / parallel script verification 30-gate fleet audit.
    {
        const w105_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w105_checkqueue.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w105"},
        });
        w105_tests.linkSystemLibrary("rocksdb");
        w105_tests.linkSystemLibrary("secp256k1");
        w105_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w105_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w105_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w105_tests.linkSystemLibrary("minisketch");
            w105_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w105_tests.root_module.addOptions("build_options", build_options);

        const run_w105_tests = b.addRunArtifact(w105_tests);
        const w105_test_step = b.step("test-w105", "Run W105 CCheckQueue parallel script verification 30-gate audit tests");
        w105_test_step.dependOn(&run_w105_tests.step);
        // Fold into the main `test` step so CI exercises W105.
        test_step.dependOn(&run_w105_tests.step);
    }

    // W107 — CompactSize + VarInt serialization 30-gate audit.
    {
        const w107_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w107_compactsize.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w107"},
        });
        w107_tests.linkSystemLibrary("rocksdb");
        w107_tests.linkSystemLibrary("secp256k1");
        w107_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w107_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w107_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w107_tests.linkSystemLibrary("minisketch");
            w107_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w107_tests.root_module.addOptions("build_options", build_options);

        const run_w107_tests = b.addRunArtifact(w107_tests);
        const w107_test_step = b.step("test-w107", "Run W107 CompactSize + VarInt serialization 30-gate audit tests");
        w107_test_step.dependOn(&run_w107_tests.step);
        // Fold into the main `test` step so CI exercises W107.
        test_step.dependOn(&run_w107_tests.step);
    }

    // Subver (user-agent) sanitization — getpeerinfo invalid-JSON DoS fix.
    {
        const subver_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_subver_sanitize.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"subver-sanitize"},
        });
        subver_tests.linkSystemLibrary("rocksdb");
        subver_tests.linkSystemLibrary("secp256k1");
        subver_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        subver_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            subver_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            subver_tests.linkSystemLibrary("minisketch");
            subver_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        subver_tests.root_module.addOptions("build_options", build_options);

        const run_subver_tests = b.addRunArtifact(subver_tests);
        const subver_test_step = b.step("test-subver", "Run getpeerinfo subver sanitization (invalid-JSON DoS) regression tests");
        subver_test_step.dependOn(&run_subver_tests.step);
        // Fold into the main `test` step so CI exercises the subver DoS fix.
        test_step.dependOn(&run_subver_tests.step);
    }

    // W108 — BlockTemplate + GBT mining RPC 30-gate audit.
    {
        const w108_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w108_gbt.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w108"},
        });
        w108_tests.linkSystemLibrary("rocksdb");
        w108_tests.linkSystemLibrary("secp256k1");
        w108_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w108_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w108_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w108_tests.linkSystemLibrary("minisketch");
            w108_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w108_tests.root_module.addOptions("build_options", build_options);

        const run_w108_tests = b.addRunArtifact(w108_tests);
        const w108_test_step = b.step("test-w108", "Run W108 BlockTemplate + GBT mining RPC 30-gate audit tests");
        w108_test_step.dependOn(&run_w108_tests.step);
        // Fold into the main `test` step so CI exercises W108.
        test_step.dependOn(&run_w108_tests.step);
    }

    // W109 — CChain + CBlockIndex + CBlockTreeDB + block-file storage 30-gate audit.
    {
        const w109_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w109_block_index.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w109"},
        });
        w109_tests.linkSystemLibrary("rocksdb");
        w109_tests.linkSystemLibrary("secp256k1");
        w109_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w109_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w109_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w109_tests.linkSystemLibrary("minisketch");
            w109_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w109_tests.root_module.addOptions("build_options", build_options);

        const run_w109_tests = b.addRunArtifact(w109_tests);
        const w109_test_step = b.step("test-w109", "Run W109 CChain + CBlockIndex + CBlockTreeDB + block-file storage 30-gate audit tests");
        w109_test_step.dependOn(&run_w109_tests.step);
        // Fold into the main `test` step so CI exercises W109.
        test_step.dependOn(&run_w109_tests.step);
    }

    // W110 — BIP-37 bloom filter 30-gate audit.
    // No RocksDB dependency (p2p.zig + v2_transport.zig + peer.zig only).
    // Run with `zig build test-w110`.
    {
        const w110_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w110_bloom_filter.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w110"},
        });
        w110_tests.linkSystemLibrary("rocksdb");
        w110_tests.linkSystemLibrary("secp256k1");
        w110_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w110_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w110_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w110_tests.linkSystemLibrary("minisketch");
            w110_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w110_tests.root_module.addOptions("build_options", build_options);

        const run_w110_tests = b.addRunArtifact(w110_tests);
        const w110_test_step = b.step("test-w110", "Run W110 BIP-37 bloom filter 30-gate audit tests");
        w110_test_step.dependOn(&run_w110_tests.step);
        // Fold into the main `test` step so CI exercises W110.
        test_step.dependOn(&run_w110_tests.step);
    }

    // W106 — CTxMemPool descendant/ancestor + RBF + package mempool 30-gate audit.
    {
        const w106_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w106_mempool.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w106"},
        });
        w106_tests.linkSystemLibrary("rocksdb");
        w106_tests.linkSystemLibrary("secp256k1");
        w106_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w106_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w106_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w106_tests.linkSystemLibrary("minisketch");
            w106_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w106_tests.root_module.addOptions("build_options", build_options);

        const run_w106_tests = b.addRunArtifact(w106_tests);
        const w106_test_step = b.step("test-w106", "Run W106 CTxMemPool descendant/ancestor + RBF + package 30-gate audit tests");
        w106_test_step.dependOn(&run_w106_tests.step);
        // Fold into the main `test` step so CI exercises W106.
        test_step.dependOn(&run_w106_tests.step);
    }

    // RPC tests run via `tests_rpc.zig` at the project root. The main
    // `tests.zig` root cannot pull in `rpc.zig` because doing so transitively
    // imports `wallet.zig`, whose `@embedFile("../resources/bip39-english.txt")`
    // only resolves when the test harness's package path is the project root
    // (one above `src/`). The wrapper file at the project root forces that
    // package layout and re-exposes `src/rpc.zig`'s tests.
    {
        const rpc_tests = b.addTest(.{
            .root_source_file = b.path("tests_rpc.zig"),
            .target = target,
            .optimize = optimize,
        });
        rpc_tests.linkSystemLibrary("rocksdb");
        rpc_tests.linkSystemLibrary("secp256k1");
        rpc_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        rpc_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            rpc_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            rpc_tests.linkSystemLibrary("minisketch");
            rpc_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        rpc_tests.root_module.addOptions("build_options", build_options);

        const run_rpc_tests = b.addRunArtifact(rpc_tests);
        const rpc_test_step = b.step("test-rpc", "Run RPC dispatch + signmessage/verifymessage/estimaterawfee/savemempool tests");
        rpc_test_step.dependOn(&run_rpc_tests.step);
        // NOTE: this step is intentionally NOT folded into the default
        // `test` step. `src/wallet.zig` has a long-standing
        // `selectCoins` / `selectCoinsWithOptions` anonymous-struct mismatch
        // that fires whenever wallet.zig is compiled as part of a test root,
        // independent of our changes. Until that is fixed, the rpc.zig
        // dispatch tests (existing + new) run via `zig build test-rpc`.
        // The `signMessageCompact` round-trip and message-hash format tests
        // live in `src/crypto.zig` and run via `zig build test`.
    }

    // T1 R5 probe parity + deferred 1.0.1 min-chainwork / checkpoint controls.
    // Same project-root package layout as tests_rpc.zig. Filter t1_r5 so
    // imported rpc/peer/wallet tests do not run. CONTROL for QUEUES.md item 3.
    {
        const t1_tests = b.addTest(.{
            .root_source_file = b.path("tests_t1_r5.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"t1_r5"},
        });
        t1_tests.linkSystemLibrary("rocksdb");
        t1_tests.linkSystemLibrary("secp256k1");
        t1_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        t1_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            t1_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            t1_tests.linkSystemLibrary("minisketch");
            t1_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        t1_tests.root_module.addOptions("build_options", build_options);

        const run_t1_tests = b.addRunArtifact(t1_tests);
        const t1_test_step = b.step(
            "test-t1-r5",
            "Run T1 R5 probe parity + min-chainwork/checkpoint production-caller tests",
        );
        t1_test_step.dependOn(&run_t1_tests.step);
    }

    // CONTROL for QUEUES.md R5 "accepts input Core rejects" class.
    // Same project-root package layout as tests_t1_r5.zig. Filter so imported
    // rpc/peer/wallet tests do not run.
    {
        const r5_inv_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_accepts_invalid.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_accepts_invalid"},
        });
        r5_inv_tests.linkSystemLibrary("rocksdb");
        r5_inv_tests.linkSystemLibrary("secp256k1");
        r5_inv_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_inv_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_inv_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_inv_tests.linkSystemLibrary("minisketch");
            r5_inv_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_inv_tests.root_module.addOptions("build_options", build_options);

        const run_r5_inv_tests = b.addRunArtifact(r5_inv_tests);
        const r5_inv_step = b.step(
            "test-r5-accepts-invalid",
            "Run R5 probes that currently accept input Core rejects",
        );
        r5_inv_step.dependOn(&run_r5_inv_tests.step);
    }

    // CONTROL for QUEUES.md R5 DATA-INTEGRITY class (getchaintxstats txcount,
    // hash-argument lookups in getdeploymentinfo / getblockfilter).
    // Same project-root package layout as tests_r5_accepts_invalid.zig.
    {
        const r5_di_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_data_integrity.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_data_integrity"},
        });
        r5_di_tests.linkSystemLibrary("rocksdb");
        r5_di_tests.linkSystemLibrary("secp256k1");
        r5_di_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_di_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_di_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_di_tests.linkSystemLibrary("minisketch");
            r5_di_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_di_tests.root_module.addOptions("build_options", build_options);

        const run_r5_di_tests = b.addRunArtifact(r5_di_tests);
        const r5_di_step = b.step(
            "test-r5-data-integrity",
            "Run R5 data-integrity probes (chain tx count, hash-arg lookups)",
        );
        r5_di_step.dependOn(&run_r5_di_tests.step);
        // Also in the default `test` step, so the release gate runs it.
        test_step.dependOn(&run_r5_di_tests.step);
    }

    // CONTROL for the R5 ERROR-CODE PARITY class (2026-09-26 live + regtest
    // R5 runs): one test per probe that failed, codes/messages read from a
    // live Core.  Same project-root package layout as tests_r5_accepts_invalid.zig.
    {
        const r5_ec_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_errcode.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_errcode"},
        });
        r5_ec_tests.linkSystemLibrary("rocksdb");
        r5_ec_tests.linkSystemLibrary("secp256k1");
        r5_ec_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_ec_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_ec_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_ec_tests.linkSystemLibrary("minisketch");
            r5_ec_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_ec_tests.root_module.addOptions("build_options", build_options);

        const run_r5_ec_tests = b.addRunArtifact(r5_ec_tests);
        const r5_ec_step = b.step(
            "test-r5-errcode",
            "Run R5 error-code / help parity controls",
        );
        r5_ec_step.dependOn(&run_r5_ec_tests.step);
        // Also in the default `test` step, so the release gate runs it.
        test_step.dependOn(&run_r5_ec_tests.step);
    }

    // CONTROL for QUEUES.md T3 createwallet(descriptors=false) / no-name.
    // Same project-root package layout as tests_r5_accepts_invalid.zig.
    {
        const r5_cw_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_createwallet.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_createwallet"},
        });
        r5_cw_tests.linkSystemLibrary("rocksdb");
        r5_cw_tests.linkSystemLibrary("secp256k1");
        r5_cw_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_cw_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_cw_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_cw_tests.linkSystemLibrary("minisketch");
            r5_cw_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_cw_tests.root_module.addOptions("build_options", build_options);

        const run_r5_cw_tests = b.addRunArtifact(r5_cw_tests);
        const r5_cw_step = b.step(
            "test-r5-createwallet",
            "Run R5 T3 createwallet Core-parity probes (legacy-refused / no-name)",
        );
        r5_cw_step.dependOn(&run_r5_cw_tests.step);
    }

    // walletpassphrase timeout must relock: signing after the unlock window
    // is -13, the key is wiped (Core wallet/rpc/encrypt.cpp RelockWallet).
    {
        const relock_tests = b.addTest(.{
            .root_source_file = b.path("tests_walletpassphrase_relock.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_walletpassphrase_relock"},
        });
        relock_tests.linkSystemLibrary("rocksdb");
        relock_tests.linkSystemLibrary("secp256k1");
        relock_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        relock_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            relock_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            relock_tests.linkSystemLibrary("minisketch");
            relock_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        relock_tests.root_module.addOptions("build_options", build_options);

        const run_relock_tests = b.addRunArtifact(relock_tests);
        const relock_step = b.step(
            "test-walletpassphrase-relock",
            "Run walletpassphrase timeout relock tests",
        );
        relock_step.dependOn(&run_relock_tests.step);
        test_step.dependOn(&run_relock_tests.step);
    }

    // CONTROL for QUEUES.md T3 getwalletinfo txcount / shape / wrong-arity.
    // Same project-root package layout as tests_r5_createwallet.zig.
    {
        const r5_gwi_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_getwalletinfo.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_getwalletinfo"},
        });
        r5_gwi_tests.linkSystemLibrary("rocksdb");
        r5_gwi_tests.linkSystemLibrary("secp256k1");
        r5_gwi_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_gwi_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_gwi_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_gwi_tests.linkSystemLibrary("minisketch");
            r5_gwi_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_gwi_tests.root_module.addOptions("build_options", build_options);

        const run_r5_gwi_tests = b.addRunArtifact(r5_gwi_tests);
        const r5_gwi_step = b.step(
            "test-r5-getwalletinfo",
            "Run R5 T3 getwalletinfo Core-parity probes (txcount / shape / arity)",
        );
        r5_gwi_step.dependOn(&run_r5_gwi_tests.step);
    }

    // CONTROL for QUEUES.md T3 listunspent filters / label / desc.
    // Same project-root package layout as tests_r5_getwalletinfo.zig.
    {
        const r5_lu_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_listunspent.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_listunspent"},
        });
        r5_lu_tests.linkSystemLibrary("rocksdb");
        r5_lu_tests.linkSystemLibrary("secp256k1");
        r5_lu_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_lu_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_lu_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_lu_tests.linkSystemLibrary("minisketch");
            r5_lu_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_lu_tests.root_module.addOptions("build_options", build_options);

        const run_r5_lu_tests = b.addRunArtifact(r5_lu_tests);
        const r5_lu_step = b.step(
            "test-r5-listunspent",
            "Run R5 T3 listunspent Core-parity probes (filters / label / desc)",
        );
        r5_lu_step.dependOn(&run_r5_lu_tests.step);
    }

    // Core-style -fallbackfee (wallet sends: estimator, then -fallbackfee, else -6).
    {
        const ff_tests = b.addTest(.{
            .root_source_file = b.path("tests_fallbackfee.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fallbackfee"},
        });
        ff_tests.linkSystemLibrary("rocksdb");
        ff_tests.linkSystemLibrary("secp256k1");
        ff_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        ff_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            ff_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            ff_tests.linkSystemLibrary("minisketch");
            ff_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        ff_tests.root_module.addOptions("build_options", build_options);

        const run_ff_tests = b.addRunArtifact(ff_tests);
        const ff_step = b.step("test-fallbackfee", "Run -fallbackfee wallet fee-source tests");
        ff_step.dependOn(&run_ff_tests.step);
    }

    // CONTROL for QUEUES.md T3 missing surface: send / backupwallet / restorewallet.
    {
        const r5_sbr_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_send_backup_restore.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_send_backup_restore"},
        });
        r5_sbr_tests.linkSystemLibrary("rocksdb");
        r5_sbr_tests.linkSystemLibrary("secp256k1");
        r5_sbr_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_sbr_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_sbr_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_sbr_tests.linkSystemLibrary("minisketch");
            r5_sbr_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_sbr_tests.root_module.addOptions("build_options", build_options);

        const run_r5_sbr_tests = b.addRunArtifact(r5_sbr_tests);
        const r5_sbr_step = b.step(
            "test-r5-send-backup-restore",
            "Run R5 T3 send/backupwallet/restorewallet Core-parity probes",
        );
        r5_sbr_step.dependOn(&run_r5_sbr_tests.step);
    }

    // CONTROL for QUEUES.md T3 remaining accept-invalid / shape / error-code.
    {
        const r5_t3_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_t3_remaining.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_t3_remaining"},
        });
        r5_t3_tests.linkSystemLibrary("rocksdb");
        r5_t3_tests.linkSystemLibrary("secp256k1");
        r5_t3_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_t3_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_t3_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_t3_tests.linkSystemLibrary("minisketch");
            r5_t3_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_t3_tests.root_module.addOptions("build_options", build_options);

        const run_r5_t3_tests = b.addRunArtifact(r5_t3_tests);
        const r5_t3_step = b.step(
            "test-r5-t3-remaining",
            "Run R5 T3 remaining Core-parity probes (accept-invalid / shape / codes)",
        );
        r5_t3_step.dependOn(&run_r5_t3_tests.step);
    }

    // CONTROL for QUEUES.md item 0: snapshot-boot missing history reported
    // as pruned=false. Filter so imported rpc/peer/wallet tests do not run.
    {
        const r5_pruned_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_pruned_history.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"r5_pruned_history"},
        });
        r5_pruned_tests.linkSystemLibrary("rocksdb");
        r5_pruned_tests.linkSystemLibrary("secp256k1");
        r5_pruned_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        r5_pruned_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            r5_pruned_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            r5_pruned_tests.linkSystemLibrary("minisketch");
            r5_pruned_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        r5_pruned_tests.root_module.addOptions("build_options", build_options);

        const run_r5_pruned_tests = b.addRunArtifact(r5_pruned_tests);
        const r5_pruned_step = b.step(
            "test-r5-pruned-history",
            "Run snapshot-boot pruned=true / getblockhash not-retained control",
        );
        r5_pruned_step.dependOn(&run_r5_pruned_tests.step);
    }

    // CONTROL for QUEUES.md item 0: background genesis→snapshot-base backfill.
    {
        const backfill_tests = b.addTest(.{
            .root_source_file = b.path("tests_r5_snapshot_backfill.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{ "historical_backfill", "snapshot_backfill" },
        });
        backfill_tests.linkSystemLibrary("rocksdb");
        backfill_tests.linkSystemLibrary("secp256k1");
        backfill_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        backfill_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            backfill_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            backfill_tests.linkSystemLibrary("minisketch");
            backfill_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        backfill_tests.root_module.addOptions("build_options", build_options);

        const run_backfill_tests = b.addRunArtifact(backfill_tests);
        const backfill_step = b.step(
            "test-historical-backfill",
            "Run snapshot-boot genesis→base header+body backfill control",
        );
        backfill_step.dependOn(&run_backfill_tests.step);
    }

    // CONTROL for QUEUES.md 60000→91705 HOL stall: historical backfill must
    // yield the one-peer getdata budget to tip+1, and far-ahead junk must not
    // occupy the drain buffer. Filter so imported peer tests do not run.
    {
        const hol_tests = b.addTest(.{
            .root_source_file = b.path("tests_ibd_hol_cap.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"ibd_hol"},
        });
        hol_tests.linkSystemLibrary("rocksdb");
        hol_tests.linkSystemLibrary("secp256k1");
        hol_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        hol_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            hol_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            hol_tests.linkSystemLibrary("minisketch");
            hol_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        hol_tests.root_module.addOptions("build_options", build_options);

        const run_hol_tests = b.addRunArtifact(hol_tests);
        const hol_step = b.step(
            "test-ibd-hol-cap",
            "Run IBD head-of-line / historical-yield / junk-buffer control",
        );
        hol_step.dependOn(&run_hol_tests.step);
    }

    // CONTROL for QUEUES.md PARALLEL SCRIPT VERIFICATION (2026-09-19).
    // Decision identity (1 vs N), failure propagation, measured scaling,
    // bounded job buffer. Filter so imported validation tests do not run.
    {
        const par_tests = b.addTest(.{
            .root_source_file = b.path("tests_parallel_script.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"parallel_script"},
        });
        par_tests.linkSystemLibrary("rocksdb");
        par_tests.linkSystemLibrary("secp256k1");
        par_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        par_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            par_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            par_tests.linkSystemLibrary("minisketch");
            par_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        par_tests.root_module.addOptions("build_options", build_options);

        const run_par_tests = b.addRunArtifact(par_tests);
        const par_step = b.step(
            "test-parallel-script",
            "Run parallel script-verification identity/failure/scaling/RSS control",
        );
        par_step.dependOn(&run_par_tests.step);
    }

    // CONTROL for QUEUES.md item 0: REORG-CANDIDATE spam loop.
    // Same project-root package layout as tests_t1_r5.zig. Filter so imported
    // rpc/peer/wallet tests do not run.
    {
        const spam_tests = b.addTest(.{
            .root_source_file = b.path("tests_reorg_candidate_spam.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"reorg_candidate_spam"},
        });
        spam_tests.linkSystemLibrary("rocksdb");
        spam_tests.linkSystemLibrary("secp256k1");
        spam_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        spam_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            spam_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            spam_tests.linkSystemLibrary("minisketch");
            spam_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        spam_tests.root_module.addOptions("build_options", build_options);

        const run_spam_tests = b.addRunArtifact(spam_tests);
        const spam_test_step = b.step(
            "test-reorg-candidate-spam",
            "Run REORG-CANDIDATE spam-loop control (repeated unknown-prev fork)",
        );
        spam_test_step.dependOn(&run_spam_tests.step);
        test_step.dependOn(&run_spam_tests.step);
    }

    // CONTROL for QUEUES.md gate 5: process still alive after logging `exit`
    // because main returns into deferred UTXO / block-cache teardown.
    {
        const exit_tests = b.addTest(.{
            .root_source_file = b.path("tests_shutdown_fast_exit.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"shutdown_fast_exit"},
        });
        exit_tests.linkSystemLibrary("rocksdb");
        exit_tests.linkSystemLibrary("secp256k1");
        exit_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        exit_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            exit_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            exit_tests.linkSystemLibrary("minisketch");
            exit_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        exit_tests.root_module.addOptions("build_options", build_options);
        const run_exit_tests = b.addRunArtifact(exit_tests);
        const exit_test_step = b.step(
            "test-shutdown-fast-exit",
            "Gate 5: shutdown must process.exit after the exit log (no deferred heap walk)",
        );
        exit_test_step.dependOn(&run_exit_tests.step);
        test_step.dependOn(&run_exit_tests.step);
    }

    {
        const dial_tests = b.addTest(.{
            .root_source_file = b.path("tests_async_dials.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"async_dials"},
        });
        dial_tests.linkSystemLibrary("rocksdb");
        dial_tests.linkSystemLibrary("secp256k1");
        dial_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        dial_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            dial_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            dial_tests.linkSystemLibrary("minisketch");
            dial_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        dial_tests.root_module.addOptions("build_options", build_options);
        const run_dial_tests = b.addRunArtifact(dial_tests);
        const dial_test_step = b.step(
            "test-async-dials",
            "Outbound dials must not block the P2P message thread; stop stays prompt",
        );
        dial_test_step.dependOn(&run_dial_tests.step);
        test_step.dependOn(&run_dial_tests.step);
    }

    {
        const slot_tests = b.addTest(.{
            .root_source_file = b.path("tests_outbound_slots.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"outbound_slots"},
        });
        slot_tests.linkSystemLibrary("rocksdb");
        slot_tests.linkSystemLibrary("secp256k1");
        slot_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        slot_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            slot_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            slot_tests.linkSystemLibrary("minisketch");
            slot_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        slot_tests.root_module.addOptions("build_options", build_options);
        const run_slot_tests = b.addRunArtifact(slot_tests);
        const slot_test_step = b.step(
            "test-outbound-slots",
            "Outbound slot accounting: 8 full-relay + 2 block-relay-only",
        );
        slot_test_step.dependOn(&run_slot_tests.step);
        test_step.dependOn(&run_slot_tests.step);
    }

    {
        const hto_tests = b.addTest(.{
            .root_source_file = b.path("tests_headers_timeout_at_tip.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"headers_timeout_at_tip"},
        });
        hto_tests.linkSystemLibrary("rocksdb");
        hto_tests.linkSystemLibrary("secp256k1");
        hto_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        hto_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            hto_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            hto_tests.linkSystemLibrary("minisketch");
            hto_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        hto_tests.root_module.addOptions("build_options", build_options);
        const run_hto_tests = b.addRunArtifact(hto_tests);
        const hto_test_step = b.step(
            "test-headers-timeout-at-tip",
            "Headers timeout keeps peers level with our tip (Core ConsiderEviction)",
        );
        hto_test_step.dependOn(&run_hto_tests.step);
        test_step.dependOn(&run_hto_tests.step);
    }

    // createrawtransaction vout/sequence/locktime range-check regression.
    // Same project-root wrapper as tests_rpc.zig (src/rpc.zig transitively
    // imports src/wallet.zig, whose @embedFile only resolves from the project
    // root), filtered to this suite's own test names so the run is not
    // contaminated by the pre-existing src/peer.zig and src/wallet.zig test
    // failures that surface when rpc.zig is pulled in as a test root — the
    // same reason `test-rpc` and `test-getnodeaddresses` are not folded into
    // the default `test` step. Run with `zig build test-createrawtx`.
    {
        const crt_tests = b.addTest(.{
            .root_source_file = b.path("tests_createrawtx_vout_range.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_createrawtx_vout_range"},
        });
        crt_tests.linkSystemLibrary("rocksdb");
        crt_tests.linkSystemLibrary("secp256k1");
        crt_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        crt_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            crt_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            crt_tests.linkSystemLibrary("minisketch");
            crt_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        crt_tests.root_module.addOptions("build_options", build_options);

        const run_crt_tests = b.addRunArtifact(crt_tests);
        const crt_step = b.step("test-createrawtx", "Run createrawtransaction vout/sequence/locktime Core-parity regression tests");
        crt_step.dependOn(&run_crt_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // Cast-hazard suite (#81): every RPC integer argument that reaches a
    // narrowing @intCast must be range-checked first.  Same rig and same
    // filtering rationale as test-createrawtx above.
    {
        const cast_tests = b.addTest(.{
            .root_source_file = b.path("tests_rpc_cast_hazards.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_rpc_cast_hazards"},
        });
        cast_tests.linkSystemLibrary("rocksdb");
        cast_tests.linkSystemLibrary("secp256k1");
        cast_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        cast_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            cast_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            cast_tests.linkSystemLibrary("minisketch");
            cast_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        cast_tests.root_module.addOptions("build_options", build_options);

        const run_cast_tests = b.addRunArtifact(cast_tests);
        const crt_step = b.step("test-cast-hazards", "Run the RPC narrowing-cast hazard regression tests (#81)");
        crt_step.dependOn(&run_cast_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // initialblockdownload on regtest follows Core (stale tip => IBD).
    {
        const ibd_tests = b.addTest(.{
            .root_source_file = b.path("tests_ibd_regtest.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_ibd_regtest"},
        });
        ibd_tests.linkSystemLibrary("rocksdb");
        ibd_tests.linkSystemLibrary("secp256k1");
        ibd_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        ibd_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            ibd_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            ibd_tests.linkSystemLibrary("minisketch");
            ibd_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        ibd_tests.root_module.addOptions("build_options", build_options);

        const run_ibd_tests = b.addRunArtifact(ibd_tests);
        const ibd_step = b.step("test-ibd-regtest", "Run regtest initialblockdownload parity tests");
        ibd_step.dependOn(&run_ibd_tests.step);
    }

    // Cast-hazard suite (#81): every RPC integer argument that reaches a
    // narrowing @intCast must be range-checked first.  Same rig and same
    // filtering rationale as test-createrawtx above.
    {
        const strict_tests = b.addTest(.{
            .root_source_file = b.path("tests_strict_decode.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_strict_decode"},
        });
        strict_tests.linkSystemLibrary("rocksdb");
        strict_tests.linkSystemLibrary("secp256k1");
        strict_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        strict_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            strict_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            strict_tests.linkSystemLibrary("minisketch");
            strict_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        strict_tests.root_module.addOptions("build_options", build_options);

        const run_strict_tests = b.addRunArtifact(strict_tests);
        const sd_step = b.step("test-strict-decode", "Run strict-input parity tests (getblockheader verbose, trailing tx bytes)");
        sd_step.dependOn(&run_strict_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // testmempoolaccept parity with Core (type check, -8 range, effective-*
    // fees, reject-details).  Same rig as test-strict-decode above.
    {
        const tma_tests = b.addTest(.{
            .root_source_file = b.path("tests_tma_parity.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_tma_parity"},
        });
        tma_tests.linkSystemLibrary("rocksdb");
        tma_tests.linkSystemLibrary("secp256k1");
        tma_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        tma_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            tma_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            tma_tests.linkSystemLibrary("minisketch");
            tma_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        tma_tests.root_module.addOptions("build_options", build_options);

        const run_tma_tests = b.addRunArtifact(tma_tests);
        const tma_step = b.step("test-tma-parity", "Run testmempoolaccept parity tests");
        tma_step.dependOn(&run_tma_tests.step);
    }

    // testmempoolaccept with a multi-tx array: Core's AcceptMultipleTransactions
    // (no package feerate, first failure ends validation).  Same rig as
    // test-tma-parity; also part of `test`.
    {
        const tmp_tests = b.addTest(.{
            .root_source_file = b.path("tests_tma_package.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_tma_package"},
        });
        tmp_tests.linkSystemLibrary("rocksdb");
        tmp_tests.linkSystemLibrary("secp256k1");
        tmp_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        tmp_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            tmp_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            tmp_tests.linkSystemLibrary("minisketch");
            tmp_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        tmp_tests.root_module.addOptions("build_options", build_options);

        const run_tmp_tests = b.addRunArtifact(tmp_tests);
        const tmp_step = b.step("test-tma-package", "Run testmempoolaccept multi-tx (AcceptMultipleTransactions) tests");
        tmp_step.dependOn(&run_tmp_tests.step);
        test_step.dependOn(&run_tmp_tests.step);
    }

    // sendrawtransaction of a replacement returns the txid string (Core
    // rpc/mempool.cpp).  Same rig as test-tma-package; also part of `test`.
    {
        const srt_tests = b.addTest(.{
            .root_source_file = b.path("tests_sendrawtx_replacement_txid.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_sendrawtx_replacement_txid"},
        });
        srt_tests.linkSystemLibrary("rocksdb");
        srt_tests.linkSystemLibrary("secp256k1");
        srt_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        srt_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            srt_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            srt_tests.linkSystemLibrary("minisketch");
            srt_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        srt_tests.root_module.addOptions("build_options", build_options);

        const run_srt_tests = b.addRunArtifact(srt_tests);
        const srt_step = b.step("test-sendrawtx-replacement-txid", "Run sendrawtransaction replacement result tests (txid string)");
        srt_step.dependOn(&run_srt_tests.step);
        test_step.dependOn(&run_srt_tests.step);
    }

    // Core's script-check and per-tx error strings in package results
    // (testmempoolaccept multi-tx, submitpackage).  Same rig as
    // test-tma-parity; also part of `test`.
    {
        const mes_tests = b.addTest(.{
            .root_source_file = b.path("tests_mempool_error_strings.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_mempool_error_strings"},
        });
        mes_tests.linkSystemLibrary("rocksdb");
        mes_tests.linkSystemLibrary("secp256k1");
        mes_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        mes_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            mes_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            mes_tests.linkSystemLibrary("minisketch");
            mes_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        mes_tests.root_module.addOptions("build_options", build_options);

        const run_mes_tests = b.addRunArtifact(mes_tests);
        const mes_step = b.step("test-mempool-error-strings", "Run package-result error string tests (Core ScriptErrorString, ToString tokens)");
        mes_step.dependOn(&run_mes_tests.step);
        test_step.dependOn(&run_mes_tests.step);
    }

    // Single-tx testmempoolaccept runs Core's input-policy, TRUC and script
    // checks (r3fix-clearbit-tma-single-script-checks).  Same rig as
    // test-mempool-error-strings; also part of `test`.
    {
        const tmass_tests = b.addTest(.{
            .root_source_file = b.path("tests_r3fix_tma_single_script_checks.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_r3fix_tma_single"},
        });
        tmass_tests.linkSystemLibrary("rocksdb");
        tmass_tests.linkSystemLibrary("secp256k1");
        tmass_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        tmass_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            tmass_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            tmass_tests.linkSystemLibrary("minisketch");
            tmass_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        tmass_tests.root_module.addOptions("build_options", build_options);

        const run_tmass_tests = b.addRunArtifact(tmass_tests);
        const tmass_step = b.step("test-r3fix-tma-single", "Run the single-tx testmempoolaccept full-checks tests");
        tmass_step.dependOn(&run_tmass_tests.step);
        test_step.dependOn(&run_tmass_tests.step);
    }

    // BIP54 non-witness sigop policy limit counts spent-prevout and scriptSig
    // sigops, not the tx's own outputs (policy/policy.cpp CheckSigopsBIP54).
    // Same rig as test-mempool-error-strings; also part of `test`.
    {
        const bip54_tests = b.addTest(.{
            .root_source_file = b.path("tests_bip54_sigops.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_bip54_sigops"},
        });
        bip54_tests.linkSystemLibrary("rocksdb");
        bip54_tests.linkSystemLibrary("secp256k1");
        bip54_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        bip54_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            bip54_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            bip54_tests.linkSystemLibrary("minisketch");
            bip54_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        bip54_tests.root_module.addOptions("build_options", build_options);

        const run_bip54_tests = b.addRunArtifact(bip54_tests);
        const bip54_step = b.step("test-bip54-sigops", "Run BIP54 sigop policy tests (spent-prevout sigops, package_rbf rows)");
        bip54_step.dependOn(&run_bip54_tests.step);
        test_step.dependOn(&run_bip54_tests.step);
    }

    // RBF feerate-diagram reject reason vs Core (replacement-failed).
    // Same rig as test-mempool-error-strings; also part of `test`.
    {
        const rdr_tests = b.addTest(.{
            .root_source_file = b.path("tests_rbf_diagram_reason.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_rbf_diagram_reason"},
        });
        rdr_tests.linkSystemLibrary("rocksdb");
        rdr_tests.linkSystemLibrary("secp256k1");
        rdr_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        rdr_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            rdr_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            rdr_tests.linkSystemLibrary("minisketch");
            rdr_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        rdr_tests.root_module.addOptions("build_options", build_options);

        const run_rdr_tests = b.addRunArtifact(rdr_tests);
        const rdr_step = b.step("test-rbf-diagram-reason", "Run RBF feerate-diagram reject reason tests (replacement-failed)");
        rdr_step.dependOn(&run_rdr_tests.step);
        test_step.dependOn(&run_rdr_tests.step);
    }

    // RBF evictions are applied only after the TRUC, cluster and dust gates
    // pass (Core's staged changeset). Same rig as test-rbf-diagram-reason;
    // also part of `test`.
    {
        const reag_tests = b.addTest(.{
            .root_source_file = b.path("tests_rbf_evict_after_gates.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_rbf_evict_after_gates"},
        });
        reag_tests.linkSystemLibrary("rocksdb");
        reag_tests.linkSystemLibrary("secp256k1");
        reag_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        reag_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            reag_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            reag_tests.linkSystemLibrary("minisketch");
            reag_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        reag_tests.root_module.addOptions("build_options", build_options);

        const run_reag_tests = b.addRunArtifact(reag_tests);
        const reag_step = b.step("test-rbf-evict-after-gates", "Run RBF evict-after-gates tests (rejected replacement keeps its conflicts)");
        reag_step.dependOn(&run_reag_tests.step);
        test_step.dependOn(&run_reag_tests.step);
    }

    // getdata MSG_TX / MSG_WTX serves only txs that were in the mempool before
    // the last tx inv sent to that peer (Core FindTxForGetData). Socket-pair
    // peers against a real PeerManager; also part of `test`.
    {
        const gdta_tests = b.addTest(.{
            .root_source_file = b.path("tests_getdata_tx_announced.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_getdata_tx_announced"},
        });
        gdta_tests.linkSystemLibrary("rocksdb");
        gdta_tests.linkSystemLibrary("secp256k1");
        gdta_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        gdta_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            gdta_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            gdta_tests.linkSystemLibrary("minisketch");
            gdta_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        gdta_tests.root_module.addOptions("build_options", build_options);

        const run_gdta_tests = b.addRunArtifact(gdta_tests);
        const gdta_step = b.step("test-getdata-tx-announced", "Run getdata tx announced-only tests (unannounced mempool tx gets notfound)");
        gdta_step.dependOn(&run_gdta_tests.step);
        test_step.dependOn(&run_gdta_tests.step);
    }

    // BIP-68 coin nCoinTime from the connecting block's ancestor chain (not
    // the sparse H: index).  Same rig as test-rbf-diagram-reason; part of `test`.
    {
        const b68_tests = b.addTest(.{
            .root_source_file = b.path("tests_bip68_coin_mtp_ancestor.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_bip68_coin_mtp_ancestor"},
        });
        b68_tests.linkSystemLibrary("rocksdb");
        b68_tests.linkSystemLibrary("secp256k1");
        b68_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        b68_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            b68_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            b68_tests.linkSystemLibrary("minisketch");
            b68_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        b68_tests.root_module.addOptions("build_options", build_options);

        const run_b68_tests = b.addRunArtifact(b68_tests);
        const b68_step = b.step("test-bip68-coin-mtp-ancestor", "Run BIP-68 coin-MTP ancestor-walk tests (bad-txns-nonfinal)");
        b68_step.dependOn(&run_b68_tests.step);
        test_step.dependOn(&run_b68_tests.step);
    }

    // --load-snapshot runs the assumeutxo hash_serialized gate (Core "Bad
    // snapshot content hash").  Same rig as test-bip68-coin-mtp-ancestor; part of `test`.
    {
        const shg_tests = b.addTest(.{
            .root_source_file = b.path("tests_snapshot_cli_hash_gate.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_snapshot_cli_hash_gate"},
        });
        shg_tests.linkSystemLibrary("rocksdb");
        shg_tests.linkSystemLibrary("secp256k1");
        shg_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        shg_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            shg_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            shg_tests.linkSystemLibrary("minisketch");
            shg_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        shg_tests.root_module.addOptions("build_options", build_options);

        const run_shg_tests = b.addRunArtifact(shg_tests);
        const shg_step = b.step("test-snapshot-cli-hash-gate", "Run --load-snapshot content-hash gate tests (Bad snapshot content hash)");
        shg_step.dependOn(&run_shg_tests.step);
        test_step.dependOn(&run_shg_tests.step);
    }

    // submitpackage response shape vs Core.  Same rig as test-tma-parity above.
    {
        const sps_tests = b.addTest(.{
            .root_source_file = b.path("tests_submitpackage_shape.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_submitpackage_shape"},
        });
        sps_tests.linkSystemLibrary("rocksdb");
        sps_tests.linkSystemLibrary("secp256k1");
        sps_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        sps_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            sps_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            sps_tests.linkSystemLibrary("minisketch");
            sps_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        sps_tests.root_module.addOptions("build_options", build_options);

        const run_sps_tests = b.addRunArtifact(sps_tests);
        const sps_step = b.step("test-submitpackage-shape", "Run submitpackage shape tests");
        sps_step.dependOn(&run_sps_tests.step);
    }

    // sendrawtransaction error code/message parity (own root, not in `test`).
    {
        const sre_tests = b.addTest(.{
            .root_source_file = b.path("tests_sendraw_errors.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_sendraw_errors"},
        });
        sre_tests.linkSystemLibrary("rocksdb");
        sre_tests.linkSystemLibrary("secp256k1");
        sre_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        sre_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            sre_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            sre_tests.linkSystemLibrary("minisketch");
            sre_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        sre_tests.root_module.addOptions("build_options", build_options);

        const run_sre_tests = b.addRunArtifact(sre_tests);
        const sre_step = b.step("test-sendraw-errors", "Run sendrawtransaction error parity tests");
        sre_step.dependOn(&run_sre_tests.step);
    }

    // Premature coinbase spend: Core's "tried to spend coinbase at depth N"
    // in testmempoolaccept reject-details and the sendrawtransaction message.
    // Same rig as test-mempool-error-strings; also part of `test`.
    {
        const mrd_tests = b.addTest(.{
            .root_source_file = b.path("tests_maturity_reject_details.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_maturity_reject_details"},
        });
        mrd_tests.linkSystemLibrary("rocksdb");
        mrd_tests.linkSystemLibrary("secp256k1");
        mrd_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        mrd_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            mrd_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            mrd_tests.linkSystemLibrary("minisketch");
            mrd_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        mrd_tests.root_module.addOptions("build_options", build_options);

        const run_mrd_tests = b.addRunArtifact(mrd_tests);
        const mrd_step = b.step("test-maturity-reject-details", "Run premature coinbase spend reject-details tests (depth message)");
        mrd_step.dependOn(&run_mrd_tests.step);
        test_step.dependOn(&run_mrd_tests.step);
    }

    // The P2SH redeemScript sigop limit applies only to P2SH inputs
    // (r3fix-clearbit-p2sh-sigops-prevout-blind).  Same rig as
    // test-mempool-error-strings; also part of `test`.
    {
        const p2so_tests = b.addTest(.{
            .root_source_file = b.path("tests_r3fix_p2sh_sigops_prevout_blind.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_r3fix_p2sh_sigops"},
        });
        p2so_tests.linkSystemLibrary("rocksdb");
        p2so_tests.linkSystemLibrary("secp256k1");
        p2so_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        p2so_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            p2so_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            p2so_tests.linkSystemLibrary("minisketch");
            p2so_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        p2so_tests.root_module.addOptions("build_options", build_options);

        const run_p2so_tests = b.addRunArtifact(p2so_tests);
        const p2so_step = b.step("test-r3fix-p2sh-sigops", "Run the P2SH-only redeemScript sigop limit tests");
        p2so_step.dependOn(&run_p2so_tests.step);
        test_step.dependOn(&run_p2so_tests.step);
    }

    // A tx spending only value-0 coins still gets Core's CheckTxInputs
    // bad-txns-in-belowout and the relay fee floor. Also part of `test`.
    {
        const zic_tests = b.addTest(.{
            .root_source_file = b.path("tests_zero_input_conservation.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_zero_input_conservation"},
        });
        zic_tests.linkSystemLibrary("rocksdb");
        zic_tests.linkSystemLibrary("secp256k1");
        zic_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        zic_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            zic_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            zic_tests.linkSystemLibrary("minisketch");
            zic_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        zic_tests.root_module.addOptions("build_options", build_options);

        const run_zic_tests = b.addRunArtifact(zic_tests);
        const zic_step = b.step("test-zero-input-conservation", "Run value-conservation / fee-floor tests for txs spending value-0 coins");
        zic_step.dependOn(&run_zic_tests.step);
        test_step.dependOn(&run_zic_tests.step);
    }

    // Script-check cache key commits to the whole witness (Core keys
    // m_script_execution_cache on the wtxid). Also part of `test`.
    {
        const sck_tests = b.addTest(.{
            .root_source_file = b.path("tests_script_cache_key_wtxid.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_script_cache_key_wtxid"},
        });
        sck_tests.linkSystemLibrary("rocksdb");
        sck_tests.linkSystemLibrary("secp256k1");
        sck_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        sck_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            sck_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            sck_tests.linkSystemLibrary("minisketch");
            sck_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        sck_tests.root_module.addOptions("build_options", build_options);

        const run_sck_tests = b.addRunArtifact(sck_tests);
        const sck_step = b.step("test-script-cache-key-wtxid", "Run script-check cache key (wtxid / full witness) tests");
        sck_step.dependOn(&run_sck_tests.step);
        test_step.dependOn(&run_sck_tests.step);
    }

    // Tapscript condition stack is O(1) per opcode (Core ConditionStack):
    // 50k nested OP_IF must not cost quadratic time. Also part of `test`.
    {
        const tcs_tests = b.addTest(.{
            .root_source_file = b.path("tests_tapscript_condition_stack.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_tapscript_condition_stack"},
        });
        tcs_tests.linkSystemLibrary("rocksdb");
        tcs_tests.linkSystemLibrary("secp256k1");
        tcs_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        tcs_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            tcs_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            tcs_tests.linkSystemLibrary("minisketch");
            tcs_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        tcs_tests.root_module.addOptions("build_options", build_options);

        const run_tcs_tests = b.addRunArtifact(tcs_tests);
        const tcs_step = b.step("test-tapscript-condition-stack", "Run tapscript condition-stack O(1) cost tests (Core ConditionStack)");
        tcs_step.dependOn(&run_tcs_tests.step);
        test_step.dependOn(&run_tcs_tests.step);
    }

    // setmocktime suite: regtest-only clock override RPC.
    {
        const mocktime_tests = b.addTest(.{
            .root_source_file = b.path("tests_setmocktime.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_setmocktime"},
        });
        mocktime_tests.linkSystemLibrary("rocksdb");
        mocktime_tests.linkSystemLibrary("secp256k1");
        mocktime_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        mocktime_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            mocktime_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            mocktime_tests.linkSystemLibrary("minisketch");
            mocktime_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        mocktime_tests.root_module.addOptions("build_options", build_options);

        const run_mocktime_tests = b.addRunArtifact(mocktime_tests);
        const mt_step = b.step("test-setmocktime", "Run the setmocktime RPC tests");
        mt_step.dependOn(&run_mocktime_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // createpsbt output-building suite (#82): shares createrawtransaction's
    // builder, so the address is decoded and amounts are range-checked.
    {
        const psbtout_tests = b.addTest(.{
            .root_source_file = b.path("tests_createpsbt_outputs.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_createpsbt_outputs"},
        });
        psbtout_tests.linkSystemLibrary("rocksdb");
        psbtout_tests.linkSystemLibrary("secp256k1");
        psbtout_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        psbtout_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            psbtout_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            psbtout_tests.linkSystemLibrary("minisketch");
            psbtout_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        psbtout_tests.root_module.addOptions("build_options", build_options);

        const run_psbtout_tests = b.addRunArtifact(psbtout_tests);
        const crt_step = b.step("test-createpsbt-outputs", "Run the createpsbt output-building regression tests (#82)");
        crt_step.dependOn(&run_psbtout_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // listunspent coinbase-maturity off-by-one regression (wallet-import arm).
    {
        const lumat_tests = b.addTest(.{
            .root_source_file = b.path("tests_listunspent_maturity.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_listunspent_maturity"},
        });
        lumat_tests.linkSystemLibrary("rocksdb");
        lumat_tests.linkSystemLibrary("secp256k1");
        lumat_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        lumat_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            lumat_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            lumat_tests.linkSystemLibrary("minisketch");
            lumat_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        lumat_tests.root_module.addOptions("build_options", build_options);

        const run_lumat_tests = b.addRunArtifact(lumat_tests);
        const crt_step = b.step("test-listunspent-maturity", "Run the listunspent coinbase maturity regression tests");
        crt_step.dependOn(&run_lumat_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // getnodeaddresses Core-parity regression. Same wrapper as test-rpc
    // (tests_rpc.zig re-exposes src/rpc.zig's tests), filtered to just the
    // getnodeaddresses test names so the run isn't contaminated by the
    // pre-existing src/peer.zig test failures that surface when peer.zig is
    // pulled in as part of an rpc.zig test root. Run with
    // `zig build test-getnodeaddresses`.
    {
        const gna_tests = b.addTest(.{
            .root_source_file = b.path("tests_rpc.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"getnodeaddresses"},
        });
        gna_tests.linkSystemLibrary("rocksdb");
        gna_tests.linkSystemLibrary("secp256k1");
        gna_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        gna_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            gna_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            gna_tests.linkSystemLibrary("minisketch");
            gna_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        gna_tests.root_module.addOptions("build_options", build_options);

        const run_gna_tests = b.addRunArtifact(gna_tests);
        const gna_step = b.step("test-getnodeaddresses", "Run getnodeaddresses Core-parity regression tests");
        gna_step.dependOn(&run_gna_tests.step);
        // NOT folded into the default `test` step — same wallet.zig selectCoins
        // gotcha as test-rpc above.
    }

    // Wallet Taproot tests — BIP-86 tweak + BIP-341 sighash wire-up (W20).
    // Same wrapper pattern as tests_rpc.zig: the test root lives at the
    // project root so `src/wallet.zig`'s `@embedFile("../resources/bip39-english.txt")`
    // resolves correctly. Run with `zig build test-wallet-taproot`.
    {
        const wallet_taproot_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_taproot.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only the W20 test names so we don't drag in the
            // unrelated pre-existing wallet.zig tests (some of which leak
            // in a way that's outside the scope of this wave).
            .filters = &[_][]const u8{ "BIP-86", "BIP-341", "BIP-39", "wallet computeTaprootSigHash", "signInput .p2tr", "Wallet.initFromMnemonic" },
        });
        wallet_taproot_tests.linkSystemLibrary("rocksdb");
        wallet_taproot_tests.linkSystemLibrary("secp256k1");
        wallet_taproot_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        wallet_taproot_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            wallet_taproot_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            wallet_taproot_tests.linkSystemLibrary("minisketch");
            wallet_taproot_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        wallet_taproot_tests.root_module.addOptions("build_options", build_options);

        const run_wallet_taproot_tests = b.addRunArtifact(wallet_taproot_tests);
        const wt_step = b.step("test-wallet-taproot", "Run wallet BIP-86 + BIP-341 sighash tests (W20)");
        wt_step.dependOn(&run_wallet_taproot_tests.step);
        // NOTE: deliberately NOT folded into `test` — same reason as
        // test-rpc above (selectCoins anonymous-struct compile error
        // surfaces whenever wallet.zig is a test root, blocking tests.zig).
    }

    // P2WSH + P2SH-P2WSH wallet tests (W29-C / Phase-2). Same wrapper
    // pattern as tests_wallet_taproot.zig: project-root wrapper so
    // `src/wallet.zig`'s `@embedFile("../resources/bip39-english.txt")`
    // resolves correctly. Run with `zig build test-wallet-segwit-v0`.
    {
        const ws_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_segwit_v0.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only the W29-C / W38 test names so we don't drag in the
            // unrelated pre-existing wallet.zig tests (same gotcha as
            // tests_wallet_taproot.zig — the selectCoins anonymous-struct
            // mismatch surfaces whenever wallet.zig is a test root).
            .filters = &[_][]const u8{ "W29-C", "W38" },
        });
        ws_tests.linkSystemLibrary("rocksdb");
        ws_tests.linkSystemLibrary("secp256k1");
        ws_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        ws_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            ws_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            ws_tests.linkSystemLibrary("minisketch");
            ws_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        ws_tests.root_module.addOptions("build_options", build_options);

        const run_ws_tests = b.addRunArtifact(ws_tests);
        const ws_step = b.step(
            "test-wallet-segwit-v0",
            "Run wallet P2WSH + P2SH-P2WSH multisig tests (W29-C)",
        );
        ws_step.dependOn(&run_ws_tests.step);
        // NOTE: deliberately NOT folded into `test` — same reason as
        // test-wallet-taproot above (selectCoins anonymous-struct compile
        // error surfaces whenever wallet.zig is a test root).
    }

    // PSBT P2SH commitment-check tests (W31). The PSBT module has no
    // `@embedFile` of its own and doesn't depend on `wallet.zig`, so
    // the test root can sit directly under `src/` (no project-root
    // wrapper). Linked against secp256k1 + sha256_shani because
    // `crypto.zig` cImports them unconditionally. Run with
    // `zig build test-p2sh-commitment`.
    {
        const p2sh_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_p2sh_commitment.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only the W31 tests so we don't drag in
            // pre-existing psbt.zig tests (the serialize-round-trip
            // / base64 / bip32-derivation trio fails when psbt.zig
            // is a test root because of an unrelated path pulled
            // out of `serialize.readTransaction` — surfaced before
            // W31, not in scope to fix here). Same filter pattern
            // used by tests_wallet_taproot / tests_wallet_segwit_v0.
            .filters = &[_][]const u8{"W31"},
        });
        p2sh_tests.linkSystemLibrary("secp256k1");
        p2sh_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        p2sh_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            p2sh_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        p2sh_tests.root_module.addOptions("build_options", build_options);

        const run_p2sh_tests = b.addRunArtifact(p2sh_tests);
        const p2sh_step = b.step(
            "test-p2sh-commitment",
            "Run PSBT P2SH commitment-check tests (W31)",
        );
        p2sh_step.dependOn(&run_p2sh_tests.step);
        // Folded into the default `test` step — the test root only
        // pulls in psbt.zig + types.zig + serialize.zig + crypto.zig,
        // which are clean of the wallet.zig selectCoins mismatch that
        // blocks tests_rpc / tests_wallet_*.
        test_step.dependOn(&run_p2sh_tests.step);
    }

    // BIP-152 compact-block audit tests (W89).
    // Tests p2p.zig gates (deser bounds, differential encode/decode) and the
    // SipHash key derivation.  No RocksDB or wallet dependency.
    // Run with `zig build test-bip152`.
    {
        const bip152_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_bip152.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W89 BIP-152"},
        });
        bip152_tests.linkSystemLibrary("secp256k1");
        bip152_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        bip152_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            bip152_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        bip152_tests.root_module.addOptions("build_options", build_options);

        const run_bip152_tests = b.addRunArtifact(bip152_tests);
        const bip152_step = b.step(
            "test-bip152",
            "Run BIP-152 compact-block audit tests (W89)",
        );
        bip152_step.dependOn(&run_bip152_tests.step);
        // Fold into the main `test` step — no wallet.zig dependency,
        // so no selectCoins compile-error risk.
        test_step.dependOn(&run_bip152_tests.step);
    }

    // W112 — BIP-152 compact-blocks 30-gate audit tests (FIX-42: BUG-4+8).
    // Tests p2p.zig constants, wire-format gates, and verifies BUG-4/BUG-8 fixes.
    // No RocksDB or wallet dependency (imports p2p.zig, serialize.zig, crypto.zig).
    // Run with `zig build test-w112`.
    {
        const w112_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w112_compact_blocks.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W112"},
        });
        w112_tests.linkSystemLibrary("secp256k1");
        w112_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w112_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w112_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        w112_tests.root_module.addOptions("build_options", build_options);

        const run_w112_tests = b.addRunArtifact(w112_tests);
        const w112_step = b.step(
            "test-w112",
            "Run W112 BIP-152 compact-blocks 30-gate audit tests (FIX-42 BUG-4+8)",
        );
        w112_step.dependOn(&run_w112_tests.step);
        // Fold into the main `test` step — no wallet.zig dependency.
        test_step.dependOn(&run_w112_tests.step);
    }

    // PSBT W47 multisig finalize + sort-on-emit tests. Same wiring shape
    // as test-p2sh-commitment above (psbt.zig has no @embedFile and
    // doesn't pull wallet.zig). Run with `zig build test-psbt-w47`.
    {
        const w47_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_psbt_w47.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W47"},
        });
        w47_tests.linkSystemLibrary("secp256k1");
        w47_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w47_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w47_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        w47_tests.root_module.addOptions("build_options", build_options);

        const run_w47_tests = b.addRunArtifact(w47_tests);
        const w47_step = b.step(
            "test-psbt-w47",
            "Run PSBT multisig finalize + sort-on-emit tests (W47)",
        );
        w47_step.dependOn(&run_w47_tests.step);
        test_step.dependOn(&run_w47_tests.step);
    }

    // W111 Wallet / HD / Descriptors audit tests. Same wrapper pattern as
    // tests_wallet_taproot.zig: project-root wrapper so wallet.zig's
    // @embedFile("../resources/bip39-english.txt") resolves correctly.
    // Run with `zig build test-wallet-w111`.
    // NOT folded into the default `test` step — wallet.zig pulls secp256k1
    // and the selectCoins anonymous-struct compile error blocks tests.zig.
    {
        const w111_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_w111.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W111"},
        });
        w111_tests.linkSystemLibrary("rocksdb");
        w111_tests.linkSystemLibrary("secp256k1");
        w111_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w111_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w111_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w111_tests.linkSystemLibrary("minisketch");
            w111_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w111_tests.root_module.addOptions("build_options", build_options);

        const run_w111_tests = b.addRunArtifact(w111_tests);
        const w111_step = b.step(
            "test-wallet-w111",
            "Run W111 wallet / HD / descriptors audit tests",
        );
        w111_step.dependOn(&run_w111_tests.step);
    }

    // W118 Wallet audit (second-wave wallet 30-gate). Same wrapper pattern as
    // tests_wallet_w111.zig: project-root wrapper so wallet.zig's
    // @embedFile("../resources/bip39-english.txt") resolves correctly.
    // Run with `zig build test-wallet-w118`.
    // NOT folded into the default `test` step — same reason as W111.
    {
        const w118_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_w118.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W118"},
        });
        w118_tests.linkSystemLibrary("rocksdb");
        w118_tests.linkSystemLibrary("secp256k1");
        w118_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w118_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w118_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w118_tests.linkSystemLibrary("minisketch");
            w118_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w118_tests.root_module.addOptions("build_options", build_options);

        const run_w118_tests = b.addRunArtifact(w118_tests);
        const w118_step = b.step(
            "test-wallet-w118",
            "Run W118 wallet audit tests (descriptors, BIP-32, PSBT, fee bumping, send, UTXO)",
        );
        w118_step.dependOn(&run_w118_tests.step);
    }

    // Wallet restart-persistence regression tests (sweep wa0fq5wtk). Same
    // wrapper pattern as tests_wallet_w111.zig: project-root wrapper so
    // wallet.zig's @embedFile("../resources/bip39-english.txt") resolves.
    // Run with `zig build test-wallet-persistence`.
    // NOT folded into the default `test` step — same reason as W111 (wallet.zig
    // as a test root drags in the selectCoins anonymous-struct compile error).
    {
        const wp_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_persistence.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"wallet-persistence"},
        });
        wp_tests.linkSystemLibrary("rocksdb");
        wp_tests.linkSystemLibrary("secp256k1");
        wp_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        wp_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            wp_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            wp_tests.linkSystemLibrary("minisketch");
            wp_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        wp_tests.root_module.addOptions("build_options", build_options);

        const run_wp_tests = b.addRunArtifact(wp_tests);
        const wp_step = b.step(
            "test-wallet-persistence",
            "Run wallet restart-persistence regression tests (auto-load, atomic+durable save, fault-tolerant load, sync watermark)",
        );
        wp_step.dependOn(&run_wp_tests.step);
    }

    // Wallet history regression (listtransactions send category). Same wrapper
    // pattern as tests_wallet_persistence.zig. Run `zig build test-wallet-history`.
    {
        const wh_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_history.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"wallet-history"},
        });
        wh_tests.linkSystemLibrary("rocksdb");
        wh_tests.linkSystemLibrary("secp256k1");
        wh_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        wh_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            wh_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            wh_tests.linkSystemLibrary("minisketch");
            wh_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        wh_tests.root_module.addOptions("build_options", build_options);

        const run_wh_tests = b.addRunArtifact(wh_tests);
        const wh_step = b.step("test-wallet-history", "Run wallet history (listtransactions send category) regression");
        wh_step.dependOn(&run_wh_tests.step);
    }

    // W113 Coin selection audit tests. Same wrapper pattern as
    // tests_wallet_w111.zig: project-root wrapper so wallet.zig's
    // @embedFile("../resources/bip39-english.txt") resolves correctly.
    // Run with `zig build test-wallet-w113`.
    // NOT folded into the default `test` step — wallet.zig pulls secp256k1
    // and the selectCoins anonymous-struct compile error blocks tests.zig.
    {
        const w113_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_w113.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w113"},
        });
        w113_tests.linkSystemLibrary("rocksdb");
        w113_tests.linkSystemLibrary("secp256k1");
        w113_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w113_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w113_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w113_tests.linkSystemLibrary("minisketch");
            w113_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w113_tests.root_module.addOptions("build_options", build_options);

        const run_w113_tests = b.addRunArtifact(w113_tests);
        const w113_step = b.step(
            "test-wallet-w113",
            "Run W113 coin selection audit tests",
        );
        w113_step.dependOn(&run_w113_tests.step);
    }

    // BIP-39 mnemonic + PBKDF2 tests (W21). Same wrapper pattern as
    // tests_rpc.zig: project-root wrapper at `tests_bip39.zig` so
    // `src/bip39.zig`'s `@embedFile("../resources/bip39-english.txt")`
    // resolves correctly. Run with `zig build test-bip39`.
    {
        const bip39_tests = b.addTest(.{
            .root_source_file = b.path("tests_bip39.zig"),
            .target = target,
            .optimize = optimize,
        });
        // bip39.zig only uses Zig std crypto (no secp256k1 / no rocksdb /
        // no SHA-NI shim), but link the SHA-NI C shim defensively in case
        // something transitive in std pulls it via the build options.
        bip39_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            bip39_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        bip39_tests.root_module.addOptions("build_options", build_options);
        const run_bip39_tests = b.addRunArtifact(bip39_tests);
        const bip39_step = b.step("test-bip39", "Run BIP-39 mnemonic + PBKDF2 vector tests (W21)");
        bip39_step.dependOn(&run_bip39_tests.step);
        // Fold into the default `test` step — bip39.zig is self-contained,
        // doesn't import wallet.zig, and so doesn't trigger the
        // long-standing selectCoins anonymous-struct compile error that
        // blocks `tests_rpc.zig` and `tests_wallet_taproot.zig`.
        test_step.dependOn(&run_bip39_tests.step);
    }

    // W114 — CBlockPolicyEstimator fee estimation 30-gate audit.
    // Uses a dedicated test root (tests_w114_fee_estimation.zig) which imports
    // mempool.zig + types.zig only (no wallet.zig / no RocksDB required at runtime,
    // but rocksdb is linked because mempool.zig depends on storage.zig).
    // Run with `zig build test-w114`.
    {
        const w114_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w114_fee_estimation.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w114"},
        });
        w114_tests.linkSystemLibrary("rocksdb");
        w114_tests.linkSystemLibrary("secp256k1");
        w114_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w114_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w114_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w114_tests.linkSystemLibrary("minisketch");
            w114_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w114_tests.root_module.addOptions("build_options", build_options);

        const run_w114_tests = b.addRunArtifact(w114_tests);
        const w114_test_step = b.step("test-w114", "Run W114 CBlockPolicyEstimator fee estimation 30-gate audit tests");
        w114_test_step.dependOn(&run_w114_tests.step);
        // Fold into the main `test` step so CI exercises W114.
        test_step.dependOn(&run_w114_tests.step);
    }

    // W115 — ASMap IP-to-ASN mapping 30-gate audit.
    // Tests peer.zig + main.zig (Config) only — no RocksDB or wallet needed
    // at runtime, but rocksdb is linked because peer.zig depends on storage.zig.
    // ASMap is MISSING ENTIRELY from clearbit; all 30 gates document the absence.
    // Run with `zig build test-w115`.
    {
        const w115_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w115_asmap.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w115"},
        });
        w115_tests.linkSystemLibrary("rocksdb");
        w115_tests.linkSystemLibrary("secp256k1");
        w115_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w115_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w115_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w115_tests.linkSystemLibrary("minisketch");
            w115_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w115_tests.root_module.addOptions("build_options", build_options);

        const run_w115_tests = b.addRunArtifact(w115_tests);
        const w115_test_step = b.step("test-w115", "Run W115 ASMap IP-to-ASN mapping 30-gate audit tests");
        w115_test_step.dependOn(&run_w115_tests.step);
        // Fold into the main `test` step so CI exercises W115.
        test_step.dependOn(&run_w115_tests.step);
    }

    // W119 — BIP-78 PayJoin 30-gate audit.
    // PayJoin is MISSING ENTIRELY from clearbit; all 30 gates document the
    // absence using `@hasDecl` style assertions (W115 pattern).
    // Run with `zig build test-w119`.
    {
        const w119_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w119_payjoin.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w119"},
        });
        w119_tests.linkSystemLibrary("rocksdb");
        w119_tests.linkSystemLibrary("secp256k1");
        w119_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w119_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w119_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w119_tests.linkSystemLibrary("minisketch");
            w119_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w119_tests.root_module.addOptions("build_options", build_options);

        const run_w119_tests = b.addRunArtifact(w119_tests);
        const w119_test_step = b.step("test-w119", "Run W119 BIP-78 PayJoin 30-gate audit tests");
        w119_test_step.dependOn(&run_w119_tests.step);
        // Fold into the main `test` step so CI exercises W119.
        test_step.dependOn(&run_w119_tests.step);
    }

    // W120 — Mempool strict RBF rules 1-5 30-gate audit.
    // Reference: bitcoin-core/src/policy/rbf.{cpp,h}; BIP-125.
    // Run with `zig build test-w120`.
    {
        const w120_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w120_mempool_rbf.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w120"},
        });
        w120_tests.linkSystemLibrary("rocksdb");
        w120_tests.linkSystemLibrary("secp256k1");
        w120_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w120_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w120_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w120_tests.linkSystemLibrary("minisketch");
            w120_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w120_tests.root_module.addOptions("build_options", build_options);

        const run_w120_tests = b.addRunArtifact(w120_tests);
        const w120_test_step = b.step("test-w120", "Run W120 mempool strict RBF rules 1-5 30-gate audit tests");
        w120_test_step.dependOn(&run_w120_tests.step);
        // Fold into the main `test` step so CI exercises W120.
        test_step.dependOn(&run_w120_tests.step);
    }

    // W121 — BIP-157/158 compact block filter 30-gate audit.
    // Reference: bitcoin-core/src/blockfilter.{cpp,h}, index/blockfilterindex.{cpp,h};
    // BIP-157/158.
    // Run with `zig build test-w121`.
    {
        const w121_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w121_compact_filters.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w121"},
        });
        w121_tests.linkSystemLibrary("rocksdb");
        w121_tests.linkSystemLibrary("secp256k1");
        w121_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w121_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w121_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w121_tests.linkSystemLibrary("minisketch");
            w121_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w121_tests.root_module.addOptions("build_options", build_options);

        const run_w121_tests = b.addRunArtifact(w121_tests);
        const w121_test_step = b.step("test-w121", "Run W121 BIP-157/158 compact filter 30-gate audit tests");
        w121_test_step.dependOn(&run_w121_tests.step);
        // Fold into the main `test` step so CI exercises W121.
        test_step.dependOn(&run_w121_tests.step);
    }

    // W122 — BIP-158 GCS codec stress-vector audit.
    // Targets Golomb-Rice quotients 0/1/63/64/65/100/200/1000+ that
    // Core's blockfilters.json does NOT exercise.  Per haskoin W121
    // addendum BUG-16 (FIX-69): writers with Word64-batched unary
    // chunks can drop bits at cross-boundary writes.
    // Run with `zig build test-w122`.
    {
        const w122_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w122_gcs_stress.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w122"},
        });
        w122_tests.linkSystemLibrary("rocksdb");
        w122_tests.linkSystemLibrary("secp256k1");
        w122_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w122_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w122_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w122_tests.linkSystemLibrary("minisketch");
            w122_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w122_tests.root_module.addOptions("build_options", build_options);

        const run_w122_tests = b.addRunArtifact(w122_tests);
        const w122_test_step = b.step("test-w122", "Run W122 BIP-158 GCS codec stress-vector audit");
        w122_test_step.dependOn(&run_w122_tests.step);
        // Fold into the main `test` step so CI exercises W122.
        test_step.dependOn(&run_w122_tests.step);
    }

    // W125 — JSON-RPC error code parity 30-gate audit.
    // Reference: bitcoin-core/src/rpc/protocol.h (RPCErrorCode enum) +
    //            bitcoin-core/src/httprpc.cpp (HTTP status mapping).
    // Constant-value + source-guard tests against rpc.zig.  XFAIL-style:
    // every BUG test asserts the current (buggy) state so a future fix
    // wave can flip each gate by intentionally breaking the test.
    // See audit/w125_rpc_error_parity.md.
    // Run with `zig build test-w125`.
    {
        const w125_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w125_error_parity.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w125"},
        });
        w125_tests.linkSystemLibrary("rocksdb");
        w125_tests.linkSystemLibrary("secp256k1");
        w125_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w125_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w125_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w125_tests.linkSystemLibrary("minisketch");
            w125_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w125_tests.root_module.addOptions("build_options", build_options);

        const run_w125_tests = b.addRunArtifact(w125_tests);
        const w125_test_step = b.step("test-w125", "Run W125 JSON-RPC error code parity 30-gate audit tests");
        w125_test_step.dependOn(&run_w125_tests.step);
        // Fold into the main `test` step so CI exercises W125.
        test_step.dependOn(&run_w125_tests.step);
    }

    // W128 — AddrMan + connman + peer selection 30-gate fleet audit.
    // Reference: bitcoin-core/src/{addrman,net,banman,node/eviction}.{cpp,h}.
    // Dedicated test root (tests_w128_addrman.zig) so the audit imports
    // peer.zig + banlist.zig + p2p.zig + consensus.zig without pulling in
    // unrelated peer.zig tests via the broad `test` step.
    // Excludes BIP-155 (W117) + addrman storage/bucketing (W104) + ASMap
    // health-check (W115); see audit/w128_addrman.md for the bug catalogue.
    // Run with `zig build test-w128`.
    {
        const w128_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w128_addrman.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only our W128 tests; exclude drifted peer.zig tests
            // that this root transitively pulls in via the peer import.
            .filters = &[_][]const u8{ "w128", "tests_w128_addrman" },
        });
        w128_tests.linkSystemLibrary("rocksdb");
        w128_tests.linkSystemLibrary("secp256k1");
        w128_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w128_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w128_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w128_tests.linkSystemLibrary("minisketch");
            w128_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w128_tests.root_module.addOptions("build_options", build_options);

        const run_w128_tests = b.addRunArtifact(w128_tests);
        const w128_test_step = b.step("test-w128", "Run W128 AddrMan + connman + peer selection 30-gate audit");
        w128_test_step.dependOn(&run_w128_tests.step);
        // Fold into the main `test` step so CI exercises W128.
        test_step.dependOn(&run_w128_tests.step);
    }

    // W142 — P2P anti-eclipse hardening proof suite (Bitcoin Core v31.99).
    // Reference: bitcoin-core/src/net.cpp ThreadOpenConnections FEELER branch +
    // net_processing.cpp GETADDR handler + ProcessAddrs token bucket.
    // Dedicated test root (tests_w142_anti_eclipse.zig) so the suite imports
    // peer.zig + addrman.zig + consensus.zig without pulling in unrelated
    // peer.zig tests via the broad `test` step. Run with `zig build test-w142`.
    {
        const w142_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w142_anti_eclipse.zig"),
            .target = target,
            .optimize = optimize,
            // Filter to only our W142 tests; exclude drifted peer.zig tests
            // that this root transitively pulls in via the peer import.
            .filters = &[_][]const u8{ "w142", "tests_w142_anti_eclipse" },
        });
        w142_tests.linkSystemLibrary("rocksdb");
        w142_tests.linkSystemLibrary("secp256k1");
        w142_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w142_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w142_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w142_tests.linkSystemLibrary("minisketch");
            w142_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w142_tests.root_module.addOptions("build_options", build_options);

        const run_w142_tests = b.addRunArtifact(w142_tests);
        const w142_test_step = b.step("test-w142", "Run W142 P2P anti-eclipse hardening proof suite");
        w142_test_step.dependOn(&run_w142_tests.step);
        // Fold into the main `test` step so CI exercises W142.
        test_step.dependOn(&run_w142_tests.step);
    }

    // W143 — Faithful assumevalid script-skip gate (Core ConnectBlock:2346-2366).
    // Replaces the height-only skip (skip_via_height) in peer.zig with the
    // full 5-condition gate.  Proves that a FORK block below av_height is now
    // script-verified (was previously wrongly skipped) while an on-chain block
    // at the same height with all 5 conditions met is still skipped.
    // Run with `zig build test-w143`.
    {
        const w143_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w143_assumevalid_gate.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w143"},
        });
        w143_tests.linkSystemLibrary("rocksdb");
        w143_tests.linkSystemLibrary("secp256k1");
        w143_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w143_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w143_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w143_tests.linkSystemLibrary("minisketch");
            w143_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w143_tests.root_module.addOptions("build_options", build_options);

        const run_w143_tests = b.addRunArtifact(w143_tests);
        const w143_test_step = b.step("test-w143", "Run W143 faithful assumevalid 5-condition gate proof suite");
        w143_test_step.dependOn(&run_w143_tests.step);
        // Fold into the main `test` step so CI exercises W143.
        test_step.dependOn(&run_w143_tests.step);
    }

    // W144 — bad-diffbits enforcement: computeExpectedBits + live gate thread.
    // BEFORE: IBDValidationContext.expected_bits was always 0 (skip sentinel) because
    //   no caller computed it. The bad-diffbits gate (validation.zig:1299) was dead code.
    // AFTER: PeerManager.computeExpectedBits walks header_index + persisted headers
    //   to compute GetNextWorkRequired; validateBlockForIBDOrReject and
    //   validateHeaderContextual pass it so the gate fires on the live path.
    // Tests: computeExpectedBits correctness, validateHeaderContextual bad_diffbits,
    //   contextualCheckBlockHeader EFFECTIVE reject.
    // Run with `zig build test-w144`.
    {
        const w144_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w144_bad_diffbits.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W144"},
        });
        w144_tests.linkSystemLibrary("rocksdb");
        w144_tests.linkSystemLibrary("secp256k1");
        w144_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w144_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w144_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w144_tests.linkSystemLibrary("minisketch");
            w144_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w144_tests.root_module.addOptions("build_options", build_options);

        const run_w144_tests = b.addRunArtifact(w144_tests);
        const w144_test_step = b.step("test-w144", "Run W144 bad-diffbits enforcement (computeExpectedBits + live gate thread) tests");
        w144_test_step.dependOn(&run_w144_tests.step);
        // Fold into the main `test` step so CI exercises W144.
        test_step.dependOn(&run_w144_tests.step);
    }

    // W150 — bad-diffbits at header admission for EVERY header in a batch.
    // BEFORE: the `.headers` handler validated the whole batch, THEN inserted into
    //   header_index, so only headers[0] had a resolvable parent; headers[1..1999]
    //   were admitted with arbitrary nBits (and clearbit runs no header-time PoW
    //   check at all).  A failed retarget-window walk also fabricated `prev.bits`
    //   as the expectation, inverting the gate at a 2016-boundary.
    // AFTER: validateHeaderBatch threads a prev-pointer-linked batch overlay so
    //   every header is gated at parent.height+1 (Core validation.cpp:4084/4088),
    //   and consensus.getNextWorkRequiredChecked reports "cannot evaluate" instead
    //   of guessing — dropped without any peer penalty.
    // Tests: mid-batch difficulty-1 rejection, 2016-boundary retarget (MAINNET),
    //   truncated-window undecidability, TESTNET4 min-difficulty + BIP-94,
    //   and a negative test proving the height->hash index is never consulted.
    // Run with `zig build test-w150`.
    {
        const w150_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w150_diffbits_batch.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W150"},
        });
        w150_tests.linkSystemLibrary("rocksdb");
        w150_tests.linkSystemLibrary("secp256k1");
        w150_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w150_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w150_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w150_tests.linkSystemLibrary("minisketch");
            w150_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w150_tests.root_module.addOptions("build_options", build_options);

        const run_w150_tests = b.addRunArtifact(w150_tests);
        const w150_test_step = b.step("test-w150", "Run W150 per-header bad-diffbits batch-gate tests");
        w150_test_step.dependOn(&run_w150_tests.step);
        // Fold into the main `test` step so CI exercises W150.
        test_step.dependOn(&run_w150_tests.step);
    }

    // W150 LIVE — dead-code proof: drive PeerManager.handleMessage's `.headers`
    // arm directly and assert the bad-diffbits gate ran once per header.
    // `handleMessage` is private to peer.zig, so these tests live IN peer.zig
    // and need a peer.zig-rooted test binary.  The aggregate `src/tests.zig`
    // root does not build today (pre-existing: wallet.zig's @embedFile escapes
    // the package path), so peer.zig's in-file tests would otherwise never run.
    // Run with `zig build test-w150-live`.
    {
        const w150_live = b.addTest(.{
            .root_source_file = b.path("src/peer.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"W150 LIVE"},
        });
        w150_live.linkSystemLibrary("rocksdb");
        w150_live.linkSystemLibrary("secp256k1");
        w150_live.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w150_live.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w150_live.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w150_live.linkSystemLibrary("minisketch");
            w150_live.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w150_live.root_module.addOptions("build_options", build_options);

        const run_w150_live = b.addRunArtifact(w150_live);
        const w150_live_step = b.step("test-w150-live", "Run W150 LIVE .headers-handler dead-code proof (peer.zig-rooted)");
        w150_live_step.dependOn(&run_w150_live.step);
        test_step.dependOn(&run_w150_live.step);
    }

    // getblocktxn — BIP-152 serve path.  Drives handleMessage's `.getblocktxn`
    // arm and reads the reply off a socketpair (Core SendBlockTransactions:
    // index/depth gates, out-of-bounds misbehaving).  peer.zig-rooted for the
    // same reason as W150 LIVE above.
    // Run with `zig build test-getblocktxn`.
    {
        const gbt_tests = b.addTest(.{
            .root_source_file = b.path("src/peer.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"getblocktxn"},
        });
        gbt_tests.linkSystemLibrary("rocksdb");
        gbt_tests.linkSystemLibrary("secp256k1");
        gbt_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        gbt_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            gbt_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            gbt_tests.linkSystemLibrary("minisketch");
            gbt_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        gbt_tests.root_module.addOptions("build_options", build_options);

        const run_gbt_tests = b.addRunArtifact(gbt_tests);
        const gbt_step = b.step("test-getblocktxn", "Run BIP-152 getblocktxn serve-path tests (peer.zig-rooted)");
        gbt_step.dependOn(&run_gbt_tests.step);
        test_step.dependOn(&run_gbt_tests.step);
    }

    // recv-error ban — drives processAllMessages with a peer that sends an
    // unknown command and checks the ban list: a local peer is disconnected
    // only (Core MaybeDiscourageAndDisconnect), a routable one is banned.
    // Uses peer.zig-private test helpers, so peer.zig-rooted like the above.
    // Run with `zig build test-recv-error-ban`.
    {
        const reb_tests = b.addTest(.{
            .root_source_file = b.path("src/peer.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"recv-error ban"},
        });
        reb_tests.linkSystemLibrary("rocksdb");
        reb_tests.linkSystemLibrary("secp256k1");
        reb_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        reb_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            reb_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            reb_tests.linkSystemLibrary("minisketch");
            reb_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        reb_tests.root_module.addOptions("build_options", build_options);

        const run_reb_tests = b.addRunArtifact(reb_tests);
        const reb_step = b.step("test-recv-error-ban", "Run recv-error local-peer ban exemption tests (peer.zig-rooted)");
        reb_step.dependOn(&run_reb_tests.step);
        test_step.dependOn(&run_reb_tests.step);
    }

    // FIX-3G — ADDR/ADDRV2 peer-timestamp clamp (3G policy, fleet-wide).
    // Reference: bitcoin-core/src/net_processing.cpp:5678-5679.
    // Clamps peer-advertised nTime that is pre-2001 (≤100_000_000s) or more than
    // 10 minutes in the future to (now − 5*24h) before storing in addrman /
    // known_addresses.  Without this fix, clearbit ignored entry.timestamp
    // entirely and always stored the current wall clock, allowing peers to
    // inflate address freshness arbitrarily.
    // Run with `zig build test-fix3g`.
    {
        const fix3g_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix3g_addr_timestamp_clamp.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fix3g"},
        });
        fix3g_tests.linkSystemLibrary("rocksdb");
        fix3g_tests.linkSystemLibrary("secp256k1");
        fix3g_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fix3g_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fix3g_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            fix3g_tests.linkSystemLibrary("minisketch");
            fix3g_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fix3g_tests.root_module.addOptions("build_options", build_options);

        const run_fix3g_tests = b.addRunArtifact(fix3g_tests);
        const fix3g_step = b.step("test-fix3g", "Run FIX-3G ADDR/ADDRV2 peer-timestamp clamp tests");
        fix3g_step.dependOn(&run_fix3g_tests.step);
        // Fold into the main `test` step so CI exercises FIX-3G.
        test_step.dependOn(&run_fix3g_tests.step);
    }

    // W124 — Operator-experience 30-gate audit.
    // Reference: bitcoin-core/src/init.cpp (signals, Shutdown, Interrupt,
    //            SetupServerArgs, LockDirectory, InitLogging, WritePidFile);
    //            bitcoin-core/src/logging.{cpp,h} (BCLog::Logger, ShrinkDebugFile).
    // Source-guard tests + small filesystem round-trips against main.zig,
    // ops.zig, debug_log.zig, rpc.zig.  See audit/w124_operator_experience.md.
    // Run with `zig build test-w124`.
    {
        const w124_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w124_operator.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w124"},
        });
        w124_tests.linkSystemLibrary("rocksdb");
        w124_tests.linkSystemLibrary("secp256k1");
        w124_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w124_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w124_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w124_tests.linkSystemLibrary("minisketch");
            w124_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w124_tests.root_module.addOptions("build_options", build_options);

        const run_w124_tests = b.addRunArtifact(w124_tests);
        const w124_test_step = b.step("test-w124", "Run W124 Operator-experience 30-gate audit tests");
        w124_test_step.dependOn(&run_w124_tests.step);
        // Fold into the main `test` step so CI exercises W124.
        test_step.dependOn(&run_w124_tests.step);
    }

    // W126 — BIP-152 Compact Blocks 30-gate audit.
    // Reference: bitcoin-core/src/blockencodings.{h,cpp} (CBlockHeaderAndShortTxIDs,
    //            PartiallyDownloadedBlock, DifferenceFormatter);
    //            bitcoin-core/src/net_processing.cpp (SENDCMPCT/CMPCTBLOCK/
    //            GETBLOCKTXN/BLOCKTXN handlers, NewPoWValidBlock,
    //            MaybeSetPeerAsAnnouncingHeaderAndIDs, ProcessCompactBlockTxns).
    // XFAIL-style guards covering the BIP-152 subsystem end-to-end: sendcmpct
    // version negotiation, cmpctblock receive + reconstruction, getblocktxn
    // serve, blocktxn round-trip, HB-peer announce side, PartiallyDownloadedBlock
    // persistence, short-tx-id siphash key + 48-bit mask.
    // See audit/w126_bip152_compact_blocks.md.
    // Run with `zig build test-w126`.
    {
        const w126_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w126_bip152_compact_blocks.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w126"},
        });
        w126_tests.linkSystemLibrary("rocksdb");
        w126_tests.linkSystemLibrary("secp256k1");
        w126_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w126_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w126_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w126_tests.linkSystemLibrary("minisketch");
            w126_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w126_tests.root_module.addOptions("build_options", build_options);

        const run_w126_tests = b.addRunArtifact(w126_tests);
        const w126_test_step = b.step("test-w126", "Run W126 BIP-152 Compact Blocks 30-gate audit tests");
        w126_test_step.dependOn(&run_w126_tests.step);
        // Fold into the main `test` step so CI exercises W126.
        test_step.dependOn(&run_w126_tests.step);
    }

    // W127 — Taproot / Schnorr / Tapscript 30-gate audit.
    // Reference: bitcoin-core/src/script/interpreter.{cpp,h} (EvalChecksigTapscript,
    //            VerifyTaprootCommitment, VerifyWitnessProgram, CheckSchnorrSignature,
    //            SignatureHashSchnorr, ComputeTapleafHash, TAPROOT_LEAF_TAPSCRIPT=0xc0);
    //            bitcoin-core/src/script/script.h (ANNEX_TAG=0x50);
    //            bitcoin-core/src/script/script_error.h (SCRIPT_ERR_TAPROOT_*,
    //            SCRIPT_ERR_TAPSCRIPT_*, SCRIPT_ERR_SCHNORR_*);
    //            bitcoin-core/src/pubkey.cpp (XOnlyPubKey::VerifySchnorr);
    //            bitcoin-core/src/script/sigcache.cpp (CSignatureCache);
    //            BIPs 340 (Schnorr) / 341 (Taproot) / 342 (Tapscript).
    // XFAIL-style source-guard tests across script.zig, crypto.zig,
    // taproot_sighash.zig, sig_cache.zig + a handful of round-trip smokes.
    // See audit/w127_taproot.md.
    // Run with `zig build test-w127`.
    {
        const w127_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w127_taproot.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w127"},
        });
        w127_tests.linkSystemLibrary("rocksdb");
        w127_tests.linkSystemLibrary("secp256k1");
        w127_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w127_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w127_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w127_tests.linkSystemLibrary("minisketch");
            w127_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w127_tests.root_module.addOptions("build_options", build_options);

        const run_w127_tests = b.addRunArtifact(w127_tests);
        const w127_test_step = b.step("test-w127", "Run W127 Taproot / Schnorr / Tapscript 30-gate audit tests");
        w127_test_step.dependOn(&run_w127_tests.step);
        // Fold into the main `test` step so CI exercises W127.
        test_step.dependOn(&run_w127_tests.step);
    }

    // W129 — Coin selection deep audit (30-gate, discovery).
    // Reference: bitcoin-core/src/wallet/coinselection.{h,cpp}
    //            (BnB, KnapsackSolver, SelectCoinsSRD, CoinGrinder,
    //             GenerateChangeTarget, RecalculateWaste, OutputGroup);
    //            bitcoin-core/src/wallet/spend.cpp
    //            (AttemptSelection, ChooseSelectionResult,
    //             cost_of_change / min_viable_change derivation,
    //             SFFO plumbing);
    //            bitcoin-core/src/wallet/feebumper.cpp;
    //            bitcoin-core/src/policy/policy.cpp (GetDustThreshold).
    // XFAIL-style guards over wallet.zig's BnB + Knapsack + change /
    // SFFO / dust integration.  See audit/w129_coin_selection.md.
    // Run with `zig build test-w129`.
    {
        const w129_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w129_coin_selection.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w129"},
        });
        w129_tests.linkSystemLibrary("rocksdb");
        w129_tests.linkSystemLibrary("secp256k1");
        w129_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w129_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w129_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w129_tests.linkSystemLibrary("minisketch");
            w129_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w129_tests.root_module.addOptions("build_options", build_options);

        const run_w129_tests = b.addRunArtifact(w129_tests);
        const w129_test_step = b.step("test-w129", "Run W129 Coin selection deep audit (30 gates)");
        w129_test_step.dependOn(&run_w129_tests.step);
        // Fold into the main `test` step so CI exercises W129.
        test_step.dependOn(&run_w129_tests.step);
    }

    // W130 — BIP-125 RBF feebumper Rule 3 audit (30-gate, discovery).
    // Reference: bitcoin-core/src/wallet/feebumper.{h,cpp}
    //            (CreateRateBumpTransaction, PreconditionChecks, CheckFeeRate,
    //             EstimateFeeRate);
    //            bitcoin-core/src/policy/rbf.{cpp,h}
    //            (PaysForRBF, IsRBFOptIn, EntriesAndTxidsDisjoint);
    //            bitcoin-core/src/policy/feerate.{cpp,h}
    //            (CFeeRate::GetFee rounds UP via CeilDiv);
    //            bitcoin-core/src/util/feefrac.h (EvaluateFeeUp / EvaluateFeeDown);
    //            bitcoin-core/src/wallet/wallet.h:124 (WALLET_INCREMENTAL_RELAY_FEE).
    // XFAIL-style guards over wallet bumpFee + mempool checkRBFRules.
    // See audit/w130_bip125_feebumper_rule3.md.
    // Run with `zig build test-w130`.
    {
        const w130_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w130_bip125_feebumper_rule3.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w130"},
        });
        w130_tests.linkSystemLibrary("rocksdb");
        w130_tests.linkSystemLibrary("secp256k1");
        w130_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w130_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w130_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w130_tests.linkSystemLibrary("minisketch");
            w130_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w130_tests.root_module.addOptions("build_options", build_options);

        const run_w130_tests = b.addRunArtifact(w130_tests);
        const w130_test_step = b.step("test-w130", "Run W130 BIP-125 RBF feebumper Rule 3 30-gate audit tests");
        w130_test_step.dependOn(&run_w130_tests.step);
        // Fold into the main `test` step so CI exercises W130.
        test_step.dependOn(&run_w130_tests.step);
    }

    // W131 — Descriptors + Miniscript audit (30-gate, discovery).
    // Reference: bitcoin-core/src/script/descriptor.cpp + descriptor.h
    //            (DescriptorChecksum, PolyMod, ParseScript, ParsePubkey,
    //             ParseKeyPath, ParseHDKeypath, multipath specifier,
    //             MultisigDescriptor / TRDescriptor / RawTRDescriptor /
    //             ComboDescriptor, MAX_PUBKEYS_PER_MULTISIG / MAX_PUBKEYS_PER_MULTI_A);
    //            bitcoin-core/src/script/miniscript.cpp + miniscript.h
    //            (Type, SanitizeType, ComputeType, ComputeScriptLen,
    //             Fragment, Node::IsValid / IsSane / IsNonMalleable /
    //             CheckTimeLocksMix);
    //            BIPs 380 / 381 / 382 / 385 / 386 / 389 + ms-spec.
    // XFAIL-style guards across descriptor.zig + miniscript.zig:
    //   Group A — checksum / round-trip (G1..G4, G1+G2 PASS).
    //   Group B — descriptor language coverage (G5..G20).
    //   Group C — miniscript type system (G21..G27).
    //   Group D — miniscript parser / script lowering (G28..G30).
    // See audit/w131_descriptors_miniscript.md.
    // Run with `zig build test-w131`.
    {
        const w131_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w131_descriptors_miniscript.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w131"},
        });
        w131_tests.linkSystemLibrary("rocksdb");
        w131_tests.linkSystemLibrary("secp256k1");
        w131_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w131_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w131_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w131_tests.linkSystemLibrary("minisketch");
            w131_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w131_tests.root_module.addOptions("build_options", build_options);

        const run_w131_tests = b.addRunArtifact(w131_tests);
        const w131_test_step = b.step("test-w131", "Run W131 Descriptors + Miniscript 30-gate audit tests");
        w131_test_step.dependOn(&run_w131_tests.step);
        // Fold into the main `test` step so CI exercises W131.
        test_step.dependOn(&run_w131_tests.step);
    }

    // W132 — BIP-68 / BIP-112 / BIP-113 nSequence / OP_CSV / MTP audit
    // (30-gate, discovery).
    // Reference: bitcoin-core/src/consensus/tx_verify.cpp (IsFinalTx,
    //            CalculateSequenceLocks, EvaluateSequenceLocks,
    //            SequenceLocks);
    //            bitcoin-core/src/script/interpreter.cpp (OP_CSV opcode
    //            body, CheckSequence, CheckLockTime);
    //            bitcoin-core/src/chain.h (GetMedianTimePast,
    //            nMedianTimeSpan=11);
    //            bitcoin-core/src/primitives/transaction.h (SEQUENCE_FINAL,
    //            SEQUENCE_LOCKTIME_* constants);
    //            bitcoin-core/src/validation.cpp (ConnectBlock BIP-68).
    // XFAIL-style guards across validation.zig (calculateSequenceLocks,
    // checkSequenceLocks, isFinalTx, medianTimePast), script.zig
    // (OP_CSV / OP_CLTV opcodes), peer.zig (computePrevMtp /
    // computeMtpAtHeight), and mempool.zig (BIP-68 mempool path).
    // See audit/w132_nsequence_csv_mtp.md.
    // Run with `zig build test-w132`.
    {
        const w132_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w132_nsequence_csv_mtp.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w132"},
        });
        w132_tests.linkSystemLibrary("rocksdb");
        w132_tests.linkSystemLibrary("secp256k1");
        w132_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w132_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w132_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w132_tests.linkSystemLibrary("minisketch");
            w132_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w132_tests.root_module.addOptions("build_options", build_options);

        const run_w132_tests = b.addRunArtifact(w132_tests);
        const w132_test_step = b.step("test-w132", "Run W132 BIP-68/112/113 nSequence/CSV/MTP 30-gate audit tests");
        w132_test_step.dependOn(&run_w132_tests.step);
        // Fold into the main `test` step so CI exercises W132.
        test_step.dependOn(&run_w132_tests.step);
    }

    // W133 — Index databases (txindex + coinstatsindex) — discovery audit.
    // 30-gate matrix vs Bitcoin Core src/index/{base,txindex,coinstatsindex,
    // disktxpos,db_key}.{h,cpp}. XFAIL-style guards over indexes.zig +
    // storage.zig + main.zig + rpc.zig: 22 MISSING + 8 DIVERGE = 30 BUGs.
    // Excludes BIP-157/158 blockfilterindex (W121 + W122 own it).
    // See audit/w133_index_databases.md.
    // Run with `zig build test-w133`.
    {
        const w133_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w133_index_databases.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w133"},
        });
        w133_tests.linkSystemLibrary("rocksdb");
        w133_tests.linkSystemLibrary("secp256k1");
        w133_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w133_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w133_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w133_tests.linkSystemLibrary("minisketch");
            w133_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w133_tests.root_module.addOptions("build_options", build_options);

        const run_w133_tests = b.addRunArtifact(w133_tests);
        const w133_test_step = b.step("test-w133", "Run W133 Index databases (txindex + coinstatsindex) 30-gate audit tests");
        w133_test_step.dependOn(&run_w133_tests.step);
        // Fold into the main `test` step so CI exercises W133.
        test_step.dependOn(&run_w133_tests.step);
    }

    // W134 — BIP-37 Bloom Filter + BIP-111 NODE_BLOOM 30-gate audit (discovery).
    // Reference: bitcoin-core/src/common/bloom.{cpp,h} (CBloomFilter,
    //            CRollingBloomFilter); bitcoin-core/src/merkleblock.{cpp,h}
    //            (CMerkleBlock, CPartialMerkleTree, BitsToBytes / BytesToBits);
    //            bitcoin-core/src/net_processing.cpp (FILTERLOAD/FILTERADD/
    //            FILTERCLEAR handlers @ 4963-5033; MSG_FILTERED_BLOCK getdata
    //            @ 2438-2458; TxRelay m_bloom_filter @ 293-297);
    //            bitcoin-core/src/init.cpp (-peerbloomfilters NODE_BLOOM
    //            wiring @ 1104-1105); bitcoin-core/src/protocol.h
    //            (NODE_BLOOM = (1<<2) @ 317).
    // Extends W110 with G15/G24/G25/G28/G29 + CRollingBloomFilter
    // cross-link. XFAIL-style: BUG tests assert current (buggy/missing)
    // state; PASS tests protect the NODE_BLOOM bit + -peerbloomfilters
    // default + FIX-36 wire pipeline.
    // See audit/w134_bip37_bloom_filter.md.
    // Run with `zig build test-w134`.
    {
        const w134_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w134_bip37_bloom_filter.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w134"},
        });
        w134_tests.linkSystemLibrary("rocksdb");
        w134_tests.linkSystemLibrary("secp256k1");
        w134_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w134_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w134_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w134_tests.linkSystemLibrary("minisketch");
            w134_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w134_tests.root_module.addOptions("build_options", build_options);

        const run_w134_tests = b.addRunArtifact(w134_tests);
        const w134_test_step = b.step("test-w134", "Run W134 BIP-37 Bloom Filter + BIP-111 NODE_BLOOM 30-gate audit tests");
        w134_test_step.dependOn(&run_w134_tests.step);
        // Fold into the main `test` step so CI exercises W134.
        test_step.dependOn(&run_w134_tests.step);
    }

    // W135 — Standardness rules (IsStandardTx) audit (30-gate, discovery).
    // Reference: bitcoin-core/src/policy/policy.{h,cpp} (IsStandardTx,
    //            IsStandard, GetDust, MAX_DUST_OUTPUTS_PER_TX);
    //            bitcoin-core/src/script/solver.{h,cpp} (Solver,
    //            MatchMultisig, MatchMultiA, TxoutType incl. WITNESS_UNKNOWN);
    //            bitcoin-core/src/policy/truc_policy.h (TRUC_VERSION);
    //            bitcoin-core/src/kernel/mempool_options.h
    //            (permit_bare_multisig, max_datacarrier_bytes, dust_relay_feerate);
    //            bitcoin-core/src/consensus/tx_check.cpp (CheckTransaction).
    // XFAIL-style guards over mempool.zig:checkStandard /
    // checkWitnessStandard and script.zig:classifyScript.  See
    // audit/w135_standardness_rules.md.
    // Run with `zig build test-w135`.
    {
        const w135_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w135_standardness.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w135"},
        });
        w135_tests.linkSystemLibrary("rocksdb");
        w135_tests.linkSystemLibrary("secp256k1");
        w135_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w135_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w135_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w135_tests.linkSystemLibrary("minisketch");
            w135_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w135_tests.root_module.addOptions("build_options", build_options);

        const run_w135_tests = b.addRunArtifact(w135_tests);
        const w135_test_step = b.step("test-w135", "Run W135 Standardness rules (IsStandardTx) 30-gate audit tests");
        w135_test_step.dependOn(&run_w135_tests.step);
        // Fold into the main `test` step so CI exercises W135.
        test_step.dependOn(&run_w135_tests.step);
    }

    // W137 — PSBT v0/v2 (BIP-174 / BIP-370 / BIP-371) 30-gate audit (discovery).
    // References:
    //   bitcoin-core/src/psbt.h (PSBTInput/PSBTOutput/PartiallySignedTransaction
    //     serialize+unserialize templates; key_lookup duplicate-key detection;
    //     non-witness UTXO hash check at psbt.h:1371-1378);
    //   bitcoin-core/src/psbt.cpp (FinalizePSBT, CombinePSBTs, ExtractPSBT,
    //     PSBTInputSignedAndVerified, RemoveUnnecessaryTransactions);
    //   bitcoin-core/src/wallet/rpc/spend.cpp (walletprocesspsbt @ 1569,
    //     walletcreatefundedpsbt @ 1653, psbtbumpfee @ 1163);
    //   bitcoin-core/src/rpc/rawtransaction.cpp (decodepsbt @ 1013,
    //     combinepsbt @ 1515, finalizepsbt @ 1563, createpsbt @ 1620,
    //     converttopsbt @ 1663, utxoupdatepsbt @ 1731, joinpsbts @ 1778,
    //     analyzepsbt @ 1880).
    // BIPs 174, 370, 371, 373.
    // XFAIL-style guards over psbt.zig + wallet.zig + rpc.zig: 28 BUGs
    // across 30 gates (23 MISSING + 5 DIVERGE). Largest finding:
    // declare-init-deinit-but-never-populate dead storage on the four
    // hash-preimage maps (BUG-14); HIGH-CDIV bugs in deserialize-time
    // invariants (no duplicate-key detection, no non-witness UTXO hash
    // check, no DER-signature check, no IsFullyValid pubkey check) +
    // parse-but-no-emit asymmetry on BIP-371 fields.
    // See audit/w137_psbt.md.
    // Run with `zig build test-w137`.
    {
        const w137_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w137_psbt.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w137"},
        });
        w137_tests.linkSystemLibrary("rocksdb");
        w137_tests.linkSystemLibrary("secp256k1");
        w137_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w137_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w137_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w137_tests.linkSystemLibrary("minisketch");
            w137_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w137_tests.root_module.addOptions("build_options", build_options);

        const run_w137_tests = b.addRunArtifact(w137_tests);
        const w137_test_step = b.step("test-w137", "Run W137 PSBT v0/v2 (BIP-174 / BIP-370 / BIP-371) 30-gate audit tests");
        w137_test_step.dependOn(&run_w137_tests.step);
        // Fold into the main `test` step so CI exercises W137.
        test_step.dependOn(&run_w137_tests.step);
    }

    // W138 — assumeUTXO snapshots 30-gate audit (discovery). References:
    //   bitcoin-core/src/node/utxo_snapshot.{h,cpp} (SnapshotMetadata,
    //     SNAPSHOT_MAGIC_BYTES, SNAPSHOT_BLOCKHASH_FILENAME,
    //     SNAPSHOT_CHAINSTATE_SUFFIX, WriteSnapshotBaseBlockhash,
    //     ReadSnapshotBaseBlockhash, FindAssumeutxoChainstateDir);
    //   bitcoin-core/src/validation.cpp (ActivateSnapshot @ 5588,
    //     PopulateAndValidateSnapshot @ 5754, MaybeValidateSnapshot @ 5963,
    //     InvalidateCoinsDBOnDisk, MaybeRebalanceCaches,
    //     LoadBlockIndexDB(snapshot_blockhash));
    //   bitcoin-core/src/rpc/blockchain.cpp (dumptxoutset @ 3074,
    //     loadtxoutset @ 3368, getchainstates @ 3462,
    //     PrepareUTXOSnapshot @ 3226, WriteUTXOSnapshot @ 3265).
    // BIPs: none (assumeUTXO is a Core implementation feature, not a BIP).
    // 30 BUGs across 30 gates: largest single-impl finding is BUG-1
    // (CLI --load-snapshot skips the hash_serialized content-hash gate
    // that the RPC/in-memory path enforces) + BUG-2 (ChainStateManager
    // dead code) + BUG-3 (no getchainstates RPC) + BUG-4..5 (no
    // snapshot persistence file / chainstate dir suffix).
    // See audit/w138_assumeutxo.md.
    // Run with `zig build test-w138`.
    {
        const w138_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w138_assumeutxo.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w138"},
        });
        w138_tests.linkSystemLibrary("rocksdb");
        w138_tests.linkSystemLibrary("secp256k1");
        w138_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w138_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w138_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w138_tests.linkSystemLibrary("minisketch");
            w138_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w138_tests.root_module.addOptions("build_options", build_options);

        const run_w138_tests = b.addRunArtifact(w138_tests);
        const w138_test_step = b.step("test-w138", "Run W138 assumeUTXO snapshots 30-gate audit tests");
        w138_test_step.dependOn(&run_w138_tests.step);
        // Fold into the main `test` step so CI exercises W138.
        test_step.dependOn(&run_w138_tests.step);
    }

    // W136 — BIP-130 sendheaders + BIP-133 feefilter + BIP-339 wtxidrelay
    // 30-gate audit (discovery).  References:
    //   bitcoin-core/src/net_processing.cpp (MaybeSendSendHeaders @ 5519,
    //     MaybeSendFeefilter @ 5540, WTXIDRELAY handler @ 3921, SENDHEADERS
    //     handler @ 3896, FEEFILTER handler @ 5035, inv-wtxid-filter @
    //     4056-4063);
    //   bitcoin-core/src/node/protocol_version.h (SENDHEADERS_VERSION=70012,
    //     FEEFILTER_VERSION=70013, WTXID_RELAY_VERSION=70016);
    //   bitcoin-core/src/policy/fees/block_policy_estimator.{cpp,h}
    //     (FeeFilterRounder, MAX_FILTER_FEERATE=1e7, FEE_FILTER_SPACING=1.1).
    // BIPs 130, 133, 339.
    // XFAIL-style guards over peer.zig + p2p.zig: 17 BUGs across 30 gates.
    // Largest single-impl finding: `maybeSendFeefilter` is dead code (no
    // caller anywhere in src/).  See audit/w136_relay_flags.md.
    // Run with `zig build test-w136`.
    {
        const w136_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w136_relay_flags.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w136"},
        });
        w136_tests.linkSystemLibrary("rocksdb");
        w136_tests.linkSystemLibrary("secp256k1");
        w136_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w136_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w136_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w136_tests.linkSystemLibrary("minisketch");
            w136_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w136_tests.root_module.addOptions("build_options", build_options);

        const run_w136_tests = b.addRunArtifact(w136_tests);
        const w136_test_step = b.step("test-w136", "Run W136 BIP-130 sendheaders + BIP-133 feefilter + BIP-339 wtxidrelay 30-gate audit tests");
        w136_test_step.dependOn(&run_w136_tests.step);
        // Fold into the main `test` step so CI exercises W136.
        test_step.dependOn(&run_w136_tests.step);
    }

    // W139 — Fee estimation engine (CBlockPolicyEstimator) 30-gate audit
    // (discovery, second pass after W114).  References:
    //   bitcoin-core/src/policy/fees/block_policy_estimator.{cpp,h}
    //     (CBlockPolicyEstimator, TxConfirmStats, FeeFilterRounder,
    //      MAX_FILE_AGE=60h, FEE_FLUSH_INTERVAL=1h, OLDEST_ESTIMATE_HISTORY,
    //      validForFeeEstimation, MaxUsableEstimate, BlockSpan,
    //      HistoricalBlockSpan, estimateCombinedFee, estimateConservativeFee,
    //      FlushUnconfirmed, processBlock reorg guard);
    //   bitcoin-core/src/policy/fees/block_policy_estimator_args.{cpp,h}
    //     (FeeestPath, FEE_ESTIMATES_FILENAME);
    //   bitcoin-core/src/policy/feerate.{cpp,h}
    //     (CFeeRate, FeePerVSize, FeeRateFormat, GetFee ceil-up,
    //      GetFeePerK, CURRENCY_UNIT/ATOM);
    //   bitcoin-core/src/rpc/fees.cpp
    //     (estimatesmartfee + estimaterawfee, ParseConfirmTarget,
    //      HighestTargetTracked, FeeReason/FeeCalculation).
    // Source-grep + behavioral XFAIL guards over mempool.zig + rpc.zig:
    // 29 BUGs across 30 gates (G28 PARTIAL/no-bug — fee_estimates.dat
    // canonical filename already wired in main.zig).  Steers away from
    // W114's already-closed gates (FIX-47/FIX-48) and toward Core-specific
    // semantics W114 missed.  Largest findings:
    //   BUG-9  no validForFeeEstimation four-gate skip before trackTransaction;
    //   BUG-11 processBlock has no nBlockHeight<=nBestSeenHeight reorg guard
    //          (double-decay observable on replay);
    //   BUG-12 duplicate trackTransaction double-counts the bucket
    //          (total_counts++ fires on both calls; HashMap put overwrites).
    // See audit/w139_fee_estimation.md.
    // Run with `zig build test-w139`.
    {
        const w139_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w139_fee_estimation.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w139"},
        });
        w139_tests.linkSystemLibrary("rocksdb");
        w139_tests.linkSystemLibrary("secp256k1");
        w139_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w139_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w139_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w139_tests.linkSystemLibrary("minisketch");
            w139_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w139_tests.root_module.addOptions("build_options", build_options);

        const run_w139_tests = b.addRunArtifact(w139_tests);
        const w139_test_step = b.step("test-w139", "Run W139 Fee estimation engine (CBlockPolicyEstimator) 30-gate audit tests");
        w139_test_step.dependOn(&run_w139_tests.step);
        // Fold into the main `test` step so CI exercises W139.
        test_step.dependOn(&run_w139_tests.step);
    }

    // W140 — HTTP server + rpcauth + cookie auth + JSON-RPC dispatch
    // 30-gate audit (discovery).  References:
    //   bitcoin-core/src/httpserver.{cpp,h} (HTTPBindAddresses,
    //     http_request_cb, ClientAllowed, InitHTTPAllowList, ThreadPool,
    //     MAX_HEADERS_SIZE=8192, DEFAULT_HTTP_THREADS=16,
    //     DEFAULT_HTTP_WORKQUEUE=64, DEFAULT_HTTP_SERVER_TIMEOUT=30);
    //   bitcoin-core/src/httprpc.cpp (HTTPReq_JSONRPC, RPCAuthorized,
    //     CheckUserAuthorized, JSONErrorReply HTTP-status mapping
    //     (RPC_INVALID_REQUEST → 400, RPC_METHOD_NOT_FOUND → 404,
    //      default → 500), InitRPCAuthentication, WWW_AUTH_HEADER_DATA,
    //     250ms UninterruptibleSleep on failed auth, -rpcwhitelist,
    //     -rpcauth HMAC-SHA-256);
    //   bitcoin-core/src/rpc/request.{cpp,h} (COOKIEAUTH_USER,
    //     GenerateAuthCookie .cookie.tmp + RenameOver, GetAuthCookieFile
    //     (-rpccookiefile), JSONRPCRequest::parse jsonrpc-2.0 detection);
    //   bitcoin-core/share/rpcauth/rpcauth.py (canonical user:salt$HMAC);
    //   bitcoin-core/src/util/strencodings.h:202-210 (TimingResistantEqual);
    //   bitcoin-core/src/init.cpp:706-720 (-rpc* argspec).
    // BIPs: none.  XFAIL-style guards over rpc.zig + main.zig: 21 unique
    // BUGs across 30 gates (3 P0-SEC + 8 P1 + 9 P2 + 1 PRESENT-by-design).
    // Top P0-SEC findings:
    //   BUG-1 (G3) std.mem.eql auth compare — not constant-time;
    //   BUG-4 (G4) no -rpcauth HMAC-SHA-256 path (pushes operators to
    //         plaintext credentials);
    //   BUG-7 (G7) no -rpcallowip CIDR allow-list (W124 BUG-13 re-anchor);
    //   BUG-9 (G13) no WWW-Authenticate header on 401 (RFC-7235 violation);
    //   BUG-18 (G18) HTTP status mapping wholly absent — every reply is
    //         200 OK (W125 BUG-15+17 re-anchor).
    // See audit/w140_http_rpcauth.md.
    // Run with `zig build test-w140`.
    {
        const w140_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w140_http_rpcauth.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w140"},
        });
        w140_tests.linkSystemLibrary("rocksdb");
        w140_tests.linkSystemLibrary("secp256k1");
        w140_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w140_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w140_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w140_tests.linkSystemLibrary("minisketch");
            w140_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w140_tests.root_module.addOptions("build_options", build_options);

        const run_w140_tests = b.addRunArtifact(w140_tests);
        const w140_test_step = b.step("test-w140", "Run W140 HTTP server + rpcauth + cookie auth + JSON-RPC dispatch 30-gate audit tests");
        w140_test_step.dependOn(&run_w140_tests.step);
        // Fold into the main `test` step so CI exercises W140.
        test_step.dependOn(&run_w140_tests.step);
    }

    // W141 — ZMQ + REST + notification-script 30-gate audit (discovery).
    // References:
    //   bitcoin-core/src/zmq/zmqpublishnotifier.cpp (SendZmqMessage @ 193,
    //     NotifyBlock @ 210, NotifyBlockDisconnect 'D' @ 274,
    //     NotifyTransactionRemoval 'R' @ 288, IsZMQAddressIPV6 @ 82);
    //   bitcoin-core/src/zmq/zmqnotificationinterface.cpp (unix:// -> ipc://
    //     rewrite @ 62-64, per-topic hwm knob @ 69, IBD short-circuit @ 151-154,
    //     BlockConnected per-tx fan-out @ 180-196);
    //   bitcoin-core/src/rest.cpp (CheckWarmup @ 171-177, ParseDataFormat @ 129,
    //     MAX_REST_HEADERS_RESULTS=2000, MAX_GETUTXOS_OUTPOINTS=15, dispatch
    //     table @ 1141-1159 listing /rest/deploymentinfo, /rest/spenttxouts/,
    //     /rest/blockpart/, query-param /rest/headers/<hash>?count=N);
    //   bitcoin-core/src/init.cpp (-blocknotify @ 2008-2018,
    //     -shutdownnotify @ 255-265, -startupnotify @ 737-745);
    //   bitcoin-core/src/node/kernel_notifications.cpp (-alertnotify @ 30-47);
    //   bitcoin-core/src/wallet/init.cpp:75 + wallet.cpp:1480 (-walletnotify).
    // No BIPs.
    // XFAIL-style guards over zmq.zig + rpc.zig (REST) + main.zig (notify
    // absence): 30 BUGs across 30 gates (15 ZMQ + 9 REST + 6 NOTIFY).
    // Largest single-impl findings: 'D'/'R' sequence labels missing,
    // CheckWarmup short-circuit absent, all 5 notify-script hooks absent.
    // See audit/w141_zmq_rest_notify.md.
    // Run with `zig build test-w141`.
    {
        const w141_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_w141_zmq_rest_notify.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"w141"},
        });
        w141_tests.linkSystemLibrary("rocksdb");
        w141_tests.linkSystemLibrary("secp256k1");
        w141_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        w141_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            w141_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            w141_tests.linkSystemLibrary("minisketch");
            w141_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        w141_tests.root_module.addOptions("build_options", build_options);

        const run_w141_tests = b.addRunArtifact(w141_tests);
        const w141_test_step = b.step("test-w141", "Run W141 ZMQ + REST + notification-scripts 30-gate audit tests");
        w141_test_step.dependOn(&run_w141_tests.step);
        // Fold into the main `test` step so CI exercises W141.
        test_step.dependOn(&run_w141_tests.step);
    }

    // FIX-84 — BIP-157 P2P handler wire-up (W121 BUG-3..7 + BUG-10 closure).
    // Wire round-trip + dispatch-arm source guards + constants + DoS bounds.
    // Run with `zig build test-fix84`.
    {
        const fix84_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix84_bip157_dispatch.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fix84"},
        });
        fix84_tests.linkSystemLibrary("rocksdb");
        fix84_tests.linkSystemLibrary("secp256k1");
        fix84_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fix84_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fix84_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            fix84_tests.linkSystemLibrary("minisketch");
            fix84_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fix84_tests.root_module.addOptions("build_options", build_options);

        const run_fix84_tests = b.addRunArtifact(fix84_tests);
        const fix84_test_step = b.step("test-fix84", "Run FIX-84 BIP-157 P2P handler wire-up tests");
        fix84_test_step.dependOn(&run_fix84_tests.step);
        // Fold into the default `test` step.
        test_step.dependOn(&run_fix84_tests.step);
    }

    // FIX-62 — BIP-21 URI parser tests.
    // `bip21.zig` is intentionally self-contained (depends only on
    // `address.zig`, which depends on `crypto.zig` + `types.zig`).  No
    // wallet.zig dependency, so we can fold this into the default `test`
    // step without tripping the long-standing selectCoins anonymous-struct
    // compile error.  Run with `zig build test-bip21`.
    {
        const bip21_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix62_bip21.zig"),
            .target = target,
            .optimize = optimize,
        });
        bip21_tests.linkSystemLibrary("secp256k1");
        bip21_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        bip21_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            bip21_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        bip21_tests.root_module.addOptions("build_options", build_options);

        const run_bip21_tests = b.addRunArtifact(bip21_tests);
        const bip21_test_step = b.step("test-bip21", "Run FIX-62 BIP-21 URI parser tests");
        bip21_test_step.dependOn(&run_bip21_tests.step);
        // Fold into the default `test` step.
        test_step.dependOn(&run_bip21_tests.step);
    }

    // FIX-64 — HTTPS/TLS termination flag plumbing (W119 + FIX-64 deferral).
    // `tests_fix64_tls.zig` depends on `rpc.zig`, which transitively pulls in
    // storage (rocksdb) + secp256k1 + minisketch (when enabled).  Mirror the
    // W119 link config so the test binary actually links.
    // Run with `zig build test-fix64`.
    {
        const fix64_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix64_tls.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fix64"},
        });
        fix64_tests.linkSystemLibrary("rocksdb");
        fix64_tests.linkSystemLibrary("secp256k1");
        fix64_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fix64_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fix64_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            fix64_tests.linkSystemLibrary("minisketch");
            fix64_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fix64_tests.root_module.addOptions("build_options", build_options);

        const run_fix64_tests = b.addRunArtifact(fix64_tests);
        const fix64_test_step = b.step("test-fix64", "Run FIX-64 HTTPS/TLS flag plumbing tests");
        fix64_test_step.dependOn(&run_fix64_tests.step);
        // Fold into the default `test` step.
        test_step.dependOn(&run_fix64_tests.step);
    }

    // FIX-65 — BIP-78 PayJoin receiver foundation (plain HTTP only).
    // `tests_fix65_payjoin_receiver.zig` imports rpc.zig + psbt.zig + types.zig
    // (mirror the W119 / FIX-64 link config so the test binary actually links).
    // Run with `zig build test-fix65`.
    {
        const fix65_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix65_payjoin_receiver.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fix65"},
        });
        fix65_tests.linkSystemLibrary("rocksdb");
        fix65_tests.linkSystemLibrary("secp256k1");
        fix65_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fix65_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fix65_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            fix65_tests.linkSystemLibrary("minisketch");
            fix65_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fix65_tests.root_module.addOptions("build_options", build_options);

        const run_fix65_tests = b.addRunArtifact(fix65_tests);
        const fix65_test_step = b.step("test-fix65", "Run FIX-65 BIP-78 PayJoin receiver foundation tests");
        fix65_test_step.dependOn(&run_fix65_tests.step);
        // Fold into the default `test` step.
        test_step.dependOn(&run_fix65_tests.step);
    }

    // FIX-66 — BIP-78 PayJoin sender foundation (plain HTTP only).
    // `tests_fix66_payjoin_sender.zig` imports rpc.zig + wallet.zig +
    // psbt.zig + types.zig (mirror the FIX-65 link config — the wallet
    // pulls in secp256k1 transitively for AES-GCM/BIP-32 init paths).
    // Run with `zig build test-fix66`.
    {
        const fix66_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix66_payjoin_sender.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fix66"},
        });
        fix66_tests.linkSystemLibrary("rocksdb");
        fix66_tests.linkSystemLibrary("secp256k1");
        fix66_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fix66_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fix66_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            fix66_tests.linkSystemLibrary("minisketch");
            fix66_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fix66_tests.root_module.addOptions("build_options", build_options);

        const run_fix66_tests = b.addRunArtifact(fix66_tests);
        const fix66_test_step = b.step("test-fix66", "Run FIX-66 BIP-78 PayJoin sender foundation tests");
        fix66_test_step.dependOn(&run_fix66_tests.step);
        // Fold into the default `test` step.
        test_step.dependOn(&run_fix66_tests.step);
    }

    // FIX-67 — BIP-78 PayJoin receiver Implementation Suggestions
    // (TTL / UTXO lock / fingerprint pick / Content-Type / replay).
    // `tests_fix67_payjoin_suggestions.zig` imports rpc.zig + wallet.zig +
    // psbt.zig + types.zig + script.zig (mirror the FIX-65/66 link config).
    // Run with `zig build test-fix67`.
    {
        const fix67_tests = b.addTest(.{
            .root_source_file = b.path("src/tests_fix67_payjoin_suggestions.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"fix67"},
        });
        fix67_tests.linkSystemLibrary("rocksdb");
        fix67_tests.linkSystemLibrary("secp256k1");
        fix67_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fix67_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fix67_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            fix67_tests.linkSystemLibrary("minisketch");
            fix67_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fix67_tests.root_module.addOptions("build_options", build_options);

        const run_fix67_tests = b.addRunArtifact(fix67_tests);
        const fix67_test_step = b.step("test-fix67", "Run FIX-67 BIP-78 PayJoin Implementation Suggestions tests");
        fix67_test_step.dependOn(&run_fix67_tests.step);
        // Fold into the default `test` step.
        test_step.dependOn(&run_fix67_tests.step);
    }

    // Sighash test harness (links secp256k1 since crypto.zig requires it)
    const sighash_test = b.addExecutable(.{
        .name = "test_sighash",
        .root_source_file = b.path("src/test_sighash.zig"),
        .target = target,
        .optimize = optimize,
    });
    sighash_test.addIncludePath(.{ .cwd_relative = secp256k1_include });
    sighash_test.linkSystemLibrary("secp256k1");
    sighash_test.linkLibC();
    if (target.result.cpu.arch == .x86_64) {
        sighash_test.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
    }
    b.installArtifact(sighash_test);

    const run_sighash = b.addRunArtifact(sighash_test);
    run_sighash.step.dependOn(b.getInstallStep());
    const sighash_step = b.step("test-sighash", "Run sighash test vectors");
    sighash_step.dependOn(&run_sighash.step);

    // Script test vectors harness (links secp256k1 for real signature verification)
    const script_test = b.addExecutable(.{
        .name = "test_script",
        .root_source_file = b.path("src/test_script.zig"),
        .target = target,
        .optimize = optimize,
    });
    script_test.addIncludePath(.{ .cwd_relative = secp256k1_include });
    script_test.linkSystemLibrary("secp256k1");
    script_test.linkLibC();
    if (target.result.cpu.arch == .x86_64) {
        script_test.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
    }
    b.installArtifact(script_test);

    const run_script = b.addRunArtifact(script_test);
    run_script.step.dependOn(b.getInstallStep());
    const script_step = b.step("test-script", "Run script test vectors");
    script_step.dependOn(&run_script.step);

    // BIP-341 vector-runner shim (validates clearbit's taproot_sighash
    // module against bitcoin-core/src/test/data/bip341_wallet_vectors.json
    // via tools/bip341-vector-runner). Links secp256k1 because crypto.zig
    // imports it; the shim itself only uses sha256 + taggedHash.
    const bip341_shim = b.addExecutable(.{
        .name = "bip341_shim",
        .root_source_file = b.path("src/bip341_shim.zig"),
        .target = target,
        .optimize = optimize,
    });
    bip341_shim.addIncludePath(.{ .cwd_relative = secp256k1_include });
    bip341_shim.linkSystemLibrary("secp256k1");
    bip341_shim.linkLibC();
    if (target.result.cpu.arch == .x86_64) {
        bip341_shim.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
    }
    b.installArtifact(bip341_shim);

    // Phase B verifyscript shim (drives ScriptEngine.verify against the
    // tools/phaseb-vectors harness; same link recipe as bip341_shim —
    // libsecp256k1 + SHA-NI, no RocksDB).
    const verifyscript_shim = b.addExecutable(.{
        .name = "verifyscript_shim",
        .root_source_file = b.path("src/verifyscript_shim.zig"),
        .target = target,
        .optimize = optimize,
    });
    verifyscript_shim.addIncludePath(.{ .cwd_relative = secp256k1_include });
    verifyscript_shim.linkSystemLibrary("secp256k1");
    // The `reorg` op drives the REAL RocksDB-backed ChainState reorg mechanism
    // (storage.zig → storage_rocksdb.zig → -lrocksdb), so the shim now links
    // rocksdb like the main exe.
    verifyscript_shim.linkSystemLibrary("rocksdb");
    verifyscript_shim.linkLibC();
    verifyscript_shim.root_module.addOptions("build_options", build_options);
    if (target.result.cpu.arch == .x86_64) {
        verifyscript_shim.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
    }
    b.installArtifact(verifyscript_shim);

    // RocksDB storage tests
    {
        const rocksdb_tests = b.addTest(.{
            .root_source_file = b.path("src/storage_rocksdb.zig"),
            .target = target,
            .optimize = optimize,
        });
        rocksdb_tests.root_module.addOptions("build_options", build_options);
        rocksdb_tests.linkSystemLibrary("rocksdb");
        rocksdb_tests.linkSystemLibrary("secp256k1");
        rocksdb_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        rocksdb_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            rocksdb_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (zmq_enabled) {
            const zmq_so_path_r = "/usr/lib/x86_64-linux-gnu/libzmq.so";
            if (std.fs.cwd().access(zmq_so_path_r, .{})) |_| {
                rocksdb_tests.linkSystemLibrary("zmq");
            } else |_| {
                rocksdb_tests.addObjectFile(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu/libzmq.so.5" });
            }
        }

        const run_rocksdb_tests = b.addRunArtifact(rocksdb_tests);
        const rocksdb_test_step = b.step("test-rocksdb", "Run RocksDB-specific tests");
        rocksdb_test_step.dependOn(&run_rocksdb_tests.step);
    }

    // Add a separate step for wallet/secp256k1 tests
    if (secp256k1_enabled) {
        const wallet_tests = b.addTest(.{
            .root_source_file = b.path("src/wallet.zig"),
            .target = target,
            .optimize = optimize,
        });
        wallet_tests.linkSystemLibrary("secp256k1");
        wallet_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        wallet_tests.linkLibC();

        const run_wallet_tests = b.addRunArtifact(wallet_tests);
        const wallet_test_step = b.step("test-wallet", "Run wallet/secp256k1 tests");
        wallet_test_step.dependOn(&run_wallet_tests.step);
    }

    // Add a separate step for Erlay/minisketch tests
    if (minisketch_enabled) {
        const minisketch_tests = b.addTest(.{
            .root_source_file = b.path("src/erlay.zig"),
            .target = target,
            .optimize = optimize,
        });
        minisketch_tests.linkSystemLibrary("minisketch");
        minisketch_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        minisketch_tests.linkLibC();
        minisketch_tests.root_module.addOptions("build_options", build_options);

        const run_minisketch_tests = b.addRunArtifact(minisketch_tests);
        const minisketch_test_step = b.step("test-minisketch", "Run Erlay/minisketch tests with FFI");
        minisketch_test_step.dependOn(&run_minisketch_tests.step);
    }

    // ── fuzz-decode ─────────────────────────────────────────────────────────
    // Structured mutation smoke-fuzzer for p2p.decodePayload (src/fuzz_decode.zig).
    // ALWAYS ReleaseSafe: runtime safety must be ON so an @intCast truncation /
    // integer overflow / OOB slice in the decoder traps as a crash the fuzzer
    // can catch, regardless of the -Doptimize passed for the rest of the build.
    // Mirrors the main exe's link setup (p2p.zig -> crypto.zig -> secp256k1 +
    // SHA-NI shim + rocksdb via the types graph). See the P1.2 follow-up in
    // receipts/decoder-security-audit-flagships.md.
    {
        const fuzz_decode = b.addExecutable(.{
            .name = "fuzz-decode",
            .root_source_file = b.path("src/fuzz_decode.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        });
        fuzz_decode.linkSystemLibrary("rocksdb");
        fuzz_decode.linkSystemLibrary("secp256k1");
        fuzz_decode.addIncludePath(.{ .cwd_relative = secp256k1_include });
        fuzz_decode.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            fuzz_decode.addCSourceFile(.{ .file = b.path("src/sha256_shani.c"), .flags = shani_cflags });
        }
        if (minisketch_enabled) {
            fuzz_decode.linkSystemLibrary("minisketch");
            fuzz_decode.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        fuzz_decode.root_module.addOptions("build_options", build_options);
        // Deliberately NOT installArtifact'd: the default `zig build` (what
        // build-all.sh runs for the whole fleet) must stay lean. The fuzzer is
        // built on demand only via `zig build fuzz-decode`.

        const run_fuzz_decode = b.addRunArtifact(fuzz_decode);
        if (b.args) |a| run_fuzz_decode.addArgs(a);
        const fuzz_decode_step = b.step("fuzz-decode", "Run the P2P decodePayload smoke-fuzzer (args: [iterations] [seed])");
        fuzz_decode_step.dependOn(&run_fuzz_decode.step);
    }

    // submitblock scans a block that became the tip into the wallets.
    {
        const sw_tests = b.addTest(.{
            .root_source_file = b.path("tests_submitblock_wallet.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"submitblock-wallet"},
        });
        sw_tests.linkSystemLibrary("rocksdb");
        sw_tests.linkSystemLibrary("secp256k1");
        sw_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        sw_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            sw_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            sw_tests.linkSystemLibrary("minisketch");
            sw_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        sw_tests.root_module.addOptions("build_options", build_options);

        const run_sw_tests = b.addRunArtifact(sw_tests);
        const sw_step = b.step("test-submitblock-wallet", "Run submitblock wallet-scan tests");
        sw_step.dependOn(&run_sw_tests.step);
    }

    // getrawtransaction/getblock fee + prevout from undo data (Core TxToUniv).
    {
        const prevout_tests = b.addTest(.{
            .root_source_file = b.path("tests_prevout.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_prevout"},
        });
        prevout_tests.linkSystemLibrary("rocksdb");
        prevout_tests.linkSystemLibrary("secp256k1");
        prevout_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        prevout_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            prevout_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            prevout_tests.linkSystemLibrary("minisketch");
            prevout_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        prevout_tests.root_module.addOptions("build_options", build_options);

        const run_prevout_tests = b.addRunArtifact(prevout_tests);
        const prevout_step = b.step("test-prevout", "Run getrawtransaction/getblock prevout+fee tests");
        prevout_step.dependOn(&run_prevout_tests.step);
    }

    // getwalletinfo Core field-set regression (no legacy balance fields).
    {
        const gwi_tests = b.addTest(.{
            .root_source_file = b.path("tests_wallet_getwalletinfo_fields.zig"),
            .target = target,
            .optimize = optimize,
            .filters = &[_][]const u8{"tests_wallet_getwalletinfo_fields"},
        });
        gwi_tests.linkSystemLibrary("rocksdb");
        gwi_tests.linkSystemLibrary("secp256k1");
        gwi_tests.addIncludePath(.{ .cwd_relative = secp256k1_include });
        gwi_tests.linkLibC();
        if (target.result.cpu.arch == .x86_64) {
            gwi_tests.addCSourceFile(.{
                .file = b.path("src/sha256_shani.c"),
                .flags = shani_cflags,
            });
        }
        if (minisketch_enabled) {
            gwi_tests.linkSystemLibrary("minisketch");
            gwi_tests.addIncludePath(.{ .cwd_relative = minisketch_include });
        }
        gwi_tests.root_module.addOptions("build_options", build_options);

        const run_gwi_tests = b.addRunArtifact(gwi_tests);
        const gwi_step = b.step("test-wallet-getwalletinfo-fields", "Run the getwalletinfo field-set regression tests");
        gwi_step.dependOn(&run_gwi_tests.step);
    }
}
