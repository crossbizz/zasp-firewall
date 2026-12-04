package io.zasp.firewall;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Thin Java 22 Foreign Function &amp; Memory (FFM) bridge to {@code libzasp_ffi}.
 * Contains zero detection logic; performs type marshalling and memory cleanup only.
 */
final class NativeBridge {
    private static final ValueLayout ADDR = ValueLayout.ADDRESS;
    private static final ValueLayout I32 = ValueLayout.JAVA_INT;

    private final MemoryLayout sizeTLayout;
    private final MethodHandle zaspVersion;
    private final MethodHandle engineNew;
    private final MethodHandle engineFree;
    private final MethodHandle applyPolicyToml;
    private final MethodHandle applyRemoteConfigJson;
    private final MethodHandle checkSql;
    private final MethodHandle checkShell;
    private final MethodHandle checkPath;
    private final MethodHandle checkSsrf;
    private final MethodHandle scanGuardrails;
    private final MethodHandle checkMcpCall;
    private final MethodHandle stringFree;

    private NativeBridge(SymbolLookup lookup) {
        Linker linker = Linker.nativeLinker();
        MemoryLayout sizeT = linker.canonicalLayouts().getOrDefault("size_t", ValueLayout.JAVA_LONG);
        this.sizeTLayout = sizeT;

        this.zaspVersion = downcall(linker, lookup, "zasp_version", FunctionDescriptor.of(ADDR));
        this.engineNew = downcall(linker, lookup, "zasp_engine_new", FunctionDescriptor.of(ADDR));
        this.engineFree = downcall(linker, lookup, "zasp_engine_free", FunctionDescriptor.ofVoid(ADDR));
        this.applyPolicyToml = downcall(
                linker,
                lookup,
                "zasp_engine_apply_policy_toml",
                FunctionDescriptor.of(I32, ADDR, ADDR, sizeT));
        this.applyRemoteConfigJson = downcall(
                linker,
                lookup,
                "zasp_engine_apply_remote_config_json",
                FunctionDescriptor.of(I32, ADDR, ADDR, sizeT));
        this.checkSql = downcall(
                linker,
                lookup,
                "zasp_engine_check_sql",
                FunctionDescriptor.of(ADDR, ADDR, ADDR, ADDR, ADDR));
        this.checkShell = downcall(
                linker,
                lookup,
                "zasp_engine_check_shell",
                FunctionDescriptor.of(ADDR, ADDR, ADDR, ADDR));
        this.checkPath = downcall(
                linker,
                lookup,
                "zasp_engine_check_path",
                FunctionDescriptor.of(ADDR, ADDR, ADDR, ADDR));
        this.checkSsrf = downcall(
                linker,
                lookup,
                "zasp_engine_check_ssrf",
                FunctionDescriptor.of(ADDR, ADDR, ADDR, ADDR, ADDR));
        this.scanGuardrails = downcall(
                linker,
                lookup,
                "zasp_engine_scan_guardrails",
                FunctionDescriptor.of(ADDR, ADDR, ADDR, ADDR));
        this.checkMcpCall = downcall(
                linker,
                lookup,
                "zasp_engine_check_mcp_call",
                FunctionDescriptor.of(ADDR, ADDR, ADDR));
        this.stringFree = downcall(linker, lookup, "zasp_string_free", FunctionDescriptor.ofVoid(ADDR));
    }

    static NativeBridge load(Path explicitLibraryPath) {
        if (explicitLibraryPath != null) {
            if (!Files.isRegularFile(explicitLibraryPath)) {
                throw new UnsatisfiedLinkError("Native library not found: " + explicitLibraryPath);
            }
            SymbolLookup lookup = SymbolLookup.libraryLookup(
                    explicitLibraryPath.toAbsolutePath(), Arena.global());
            return new NativeBridge(lookup);
        }
        SymbolLookup lookup;
        Path resolved = resolveConfiguredLibraryPath();
        if (resolved != null) {
            lookup = SymbolLookup.libraryLookup(resolved, Arena.global());
        } else {
            System.loadLibrary("zasp_ffi");
            lookup = SymbolLookup.loaderLookup();
        }
        return new NativeBridge(lookup);
    }

    private static Path resolveConfiguredLibraryPath() {
        String prop = System.getProperty("zasp.ffi.library.path");
        if (prop != null && !prop.isBlank()) {
            Path p = Path.of(prop.trim());
            if (Files.isRegularFile(p)) {
                return p.toAbsolutePath();
            }
        }
        String env = System.getenv("ZASP_FFI_LIBRARY_PATH");
        if (env != null && !env.isBlank()) {
            Path p = Path.of(env.trim());
            if (Files.isRegularFile(p)) {
                return p.toAbsolutePath();
            }
        }
        return null;
    }

    private static MethodHandle downcall(
            Linker linker,
            SymbolLookup lookup,
            String symbol,
            FunctionDescriptor descriptor) {
        MemorySegment addr = lookup.find(symbol)
                .orElseThrow(() -> new UnsatisfiedLinkError("Missing native symbol: " + symbol));
        return linker.downcallHandle(addr, descriptor);
    }

    String version() throws Throwable {
        MemorySegment ptr = (MemorySegment) zaspVersion.invokeExact();
        if (ptr == null || ptr.equals(MemorySegment.NULL)) {
            return "";
        }
        return ptr.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
    }

    MemorySegment createEngine() throws Throwable {
        return (MemorySegment) engineNew.invokeExact();
    }

    void freeEngine(MemorySegment engine) throws Throwable {
        if (engine != null && !engine.equals(MemorySegment.NULL)) {
            engineFree.invokeExact(engine);
        }
    }

    int applyPolicyToml(MemorySegment engine, String toml) throws Throwable {
        byte[] bytes = toml.getBytes(StandardCharsets.UTF_8);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buf = arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes);
            if (sizeTLayout.byteSize() == 4) {
                return (int) applyPolicyToml.invokeExact(engine, buf, bytes.length);
            }
            return (int) applyPolicyToml.invokeExact(engine, buf, (long) bytes.length);
        }
    }

    int applyRemoteConfigJson(MemorySegment engine, String json) throws Throwable {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buf = arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes);
            if (sizeTLayout.byteSize() == 4) {
                return (int) applyRemoteConfigJson.invokeExact(engine, buf, bytes.length);
            }
            return (int) applyRemoteConfigJson.invokeExact(engine, buf, (long) bytes.length);
        }
    }

    String checkSql(MemorySegment engine, String dialect, String sql, String inputsJson)
            throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment dialectSeg = cStr(arena, dialect);
            MemorySegment sqlSeg = cStr(arena, sql);
            MemorySegment inputsSeg = cStr(arena, inputsJson);
            MemorySegment res = (MemorySegment) checkSql.invokeExact(engine, dialectSeg, sqlSeg, inputsSeg);
            return consumeNativeString(res);
        }
    }

    String checkShell(MemorySegment engine, String command, String inputsJson) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment cmdSeg = cStr(arena, command);
            MemorySegment inputsSeg = cStr(arena, inputsJson);
            MemorySegment res = (MemorySegment) checkShell.invokeExact(engine, cmdSeg, inputsSeg);
            return consumeNativeString(res);
        }
    }

    String checkPath(MemorySegment engine, String path, String inputsJson) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pathSeg = cStr(arena, path);
            MemorySegment inputsSeg = cStr(arena, inputsJson);
            MemorySegment res = (MemorySegment) checkPath.invokeExact(engine, pathSeg, inputsSeg);
            return consumeNativeString(res);
        }
    }

    String checkSsrf(
            MemorySegment engine,
            String url,
            String inputsJson,
            String resolvedIpsJson) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment urlSeg = cStr(arena, url);
            MemorySegment inputsSeg = cStr(arena, inputsJson);
            MemorySegment ipsSeg = cStr(arena, resolvedIpsJson);
            MemorySegment res = (MemorySegment) checkSsrf.invokeExact(engine, urlSeg, inputsSeg, ipsSeg);
            return consumeNativeString(res);
        }
    }

    String scanGuardrails(MemorySegment engine, String direction, String text) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment dirSeg = cStr(arena, direction);
            MemorySegment textSeg = cStr(arena, text);
            MemorySegment res = (MemorySegment) scanGuardrails.invokeExact(engine, dirSeg, textSeg);
            return consumeNativeString(res);
        }
    }

    String checkMcpCall(MemorySegment engine, String requestJson) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment reqSeg = cStr(arena, requestJson);
            MemorySegment res = (MemorySegment) checkMcpCall.invokeExact(engine, reqSeg);
            return consumeNativeString(res);
        }
    }

    private static MemorySegment cStr(Arena arena, String value) {
        if (value == null) {
            return MemorySegment.NULL;
        }
        return arena.allocateFrom(value, StandardCharsets.UTF_8);
    }

    private String consumeNativeString(MemorySegment ptr) throws Throwable {
        if (ptr == null || ptr.equals(MemorySegment.NULL)) {
            return null;
        }
        try {
            return ptr.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
        } finally {
            stringFree.invokeExact(ptr);
        }
    }
}
