package io.zasp.firewall;

import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe, fail-open Java facade over the Rust {@code zasp-core} engine via {@code libzasp_ffi}.
 *
 * <p>All detection and policy evaluation live in {@code crates/zasp-core}. Any internal or native
 * error fails open and returns {@link Verdict#allow()} so customer application code is never
 * broken by firewall failures.
 */
public final class ZaspFirewall implements AutoCloseable {
    private final NativeBridge bridge;
    private final ReentrantReadWriteLock lifecycleLock = new ReentrantReadWriteLock();
    private MemorySegment enginePtr;
    private boolean closed;

    private ZaspFirewall(NativeBridge bridge, MemorySegment enginePtr) {
        this.bridge = bridge;
        this.enginePtr = enginePtr;
        this.closed = (bridge == null || enginePtr == null || enginePtr.equals(MemorySegment.NULL));
    }

    /** Create a firewall instance using default library lookup ({@code zasp.ffi.library.path} or {@code java.library.path}). */
    public static ZaspFirewall create() {
        return create(null);
    }

    /**
     * Create a firewall instance loading {@code libzasp_ffi} from {@code libraryPath}.
     * Fails open into an inert instance if the native library cannot be loaded.
     */
    public static ZaspFirewall create(Path libraryPath) {
        try {
            NativeBridge bridge = NativeBridge.load(libraryPath);
            MemorySegment ptr = bridge.createEngine();
            return new ZaspFirewall(bridge, ptr);
        } catch (Throwable ignored) {
            return new ZaspFirewall(null, MemorySegment.NULL);
        }
    }

    /** Return {@code true} when the native {@code zasp-core} engine is loaded and open. */
    public boolean isActive() {
        lifecycleLock.readLock().lock();
        try {
            return !closed && bridge != null && enginePtr != null && !enginePtr.equals(MemorySegment.NULL);
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    /** Return the semantic version of {@code zasp-core}, or {@code "inert"} when inactive. */
    public String version() {
        lifecycleLock.readLock().lock();
        try {
            if (closed || bridge == null) {
                return "inert";
            }
            return bridge.version();
        } catch (Throwable ignored) {
            return "inert";
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    /** Parse, validate, and atomically apply a {@code zasp-firewall.toml} policy document. */
    public boolean applyPolicyToml(String toml) {
        if (toml == null || toml.isBlank()) {
            return false;
        }
        lifecycleLock.readLock().lock();
        try {
            if (closed || bridge == null) {
                return false;
            }
            return bridge.applyPolicyToml(enginePtr, toml) == 0;
        } catch (Throwable ignored) {
            return false;
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    /** Strictly validate and atomically apply a remote {@code zasp.firewall.config/v1} JSON bundle. */
    public boolean applyRemoteConfigJson(String json) {
        if (json == null || json.isBlank()) {
            return false;
        }
        lifecycleLock.readLock().lock();
        try {
            if (closed || bridge == null) {
                return false;
            }
            return bridge.applyRemoteConfigJson(enginePtr, json) == 0;
        } catch (Throwable ignored) {
            return false;
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    public Verdict checkSql(String dialect, String sql, List<String> inputs) {
        if (sql == null) {
            return Verdict.allow();
        }
        return runFailOpen(() -> bridge.checkSql(enginePtr, dialect, sql, Verdict.encodeStringArray(inputs)));
    }

    public void enforceSql(String dialect, String sql, List<String> inputs) {
        Verdict verdict = checkSql(dialect, sql, inputs);
        if (verdict.isBlocked()) {
            throw new FirewallBlockedError(verdict.getRuleId(), "sql");
        }
    }

    public Verdict checkShell(String command, List<String> inputs) {
        if (command == null) {
            return Verdict.allow();
        }
        return runFailOpen(() -> bridge.checkShell(enginePtr, command, Verdict.encodeStringArray(inputs)));
    }

    public Verdict checkPath(String path, List<String> inputs) {
        if (path == null) {
            return Verdict.allow();
        }
        return runFailOpen(() -> bridge.checkPath(enginePtr, path, Verdict.encodeStringArray(inputs)));
    }

    public Verdict checkSsrf(String url, List<String> inputs, List<String> resolvedIps) {
        if (url == null) {
            return Verdict.allow();
        }
        return runFailOpen(() -> bridge.checkSsrf(
                enginePtr,
                url,
                Verdict.encodeStringArray(inputs),
                Verdict.encodeStringArray(resolvedIps)));
    }

    public Verdict scanGuardrails(String direction, String text) {
        if (text == null) {
            return Verdict.allow();
        }
        return runFailOpen(() -> bridge.scanGuardrails(enginePtr, direction, text));
    }

    public Verdict checkMcpCall(String requestJson) {
        if (requestJson == null) {
            return Verdict.allow();
        }
        return runFailOpen(() -> bridge.checkMcpCall(enginePtr, requestJson));
    }

    @FunctionalInterface
    private interface NativeCall {
        String invoke() throws Throwable;
    }

    private Verdict runFailOpen(NativeCall call) {
        lifecycleLock.readLock().lock();
        try {
            if (closed || bridge == null || enginePtr == null || enginePtr.equals(MemorySegment.NULL)) {
                return Verdict.allow();
            }
            return Verdict.fromJson(call.invoke());
        } catch (Throwable ignored) {
            return Verdict.allow();
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    @Override
    public void close() {
        lifecycleLock.writeLock().lock();
        try {
            if (closed) {
                return;
            }
            closed = true;
            MemorySegment ptr = enginePtr;
            enginePtr = MemorySegment.NULL;
            if (bridge != null && ptr != null && !ptr.equals(MemorySegment.NULL)) {
                try {
                    bridge.freeEngine(ptr);
                } catch (Throwable ignored) {
                    // Fail open on shutdown.
                }
            }
        } finally {
            lifecycleLock.writeLock().unlock();
        }
    }
}
