package com.xebyte.headless;

import com.xebyte.core.McpTool;
import com.xebyte.core.McpToolGroup;
import com.xebyte.core.Response;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Local durability boundary; saving is deliberately separate from repository publication. */
@McpToolGroup(value = "headless", description = "Headless server program management (no GUI required)")
public final class WriteCheckpointService {
    private final HeadlessProgramProvider provider;

    public WriteCheckpointService(HeadlessProgramProvider provider) {
        this.provider = Objects.requireNonNull(provider);
    }
    /** Captures the admitted lease generation without persisting any capability. */
    public void setNativeWorkCompletionSupplier(java.util.function.Supplier<Runnable> supplier) {
        provider.setNativeWorkCompletionSupplier(supplier);
    }

    /** Called synchronously before a protected mutation response is returned. */
    public Map<String, Object> checkpoint(String operation) {
        try {
            return provider.checkpointWriteWork(checkpointDirectory(), operation);
        } catch (RuntimeException error) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("success", false);
            out.put("deferred", false);
            out.put("checkpoint_id", null);
            out.put("programs", List.of());
            out.put("latest_by_program", Map.of());
            out.put("code", "checkpoint_failed");
            out.put("error", "Checkpoint configuration failed (" + error.getClass().getSimpleName()
                + "): " + error.getMessage());
            return out;
        }
    }

    @McpTool(path = "/checkpoint_write_batch", method = "POST", category = "headless",
        description = "Durably save changed, safely-owned programs without checking in. Dirty read-only "
            + "or transient programs are preserved as private GZF snapshots. Busy native work is "
            + "deferred, not reported as durable; inspect success, deferred and per-program checkpoint IDs.")
    public Response checkpointWriteBatch() {
        return Response.ok(checkpoint("checkpoint_write_batch"));
    }

    private static Path checkpointDirectory() {
        String configured = System.getenv("GHIDRA_MCP_CHECKPOINT_DIR");
        if (configured != null && !configured.isBlank()) return Path.of(configured);
        String state = System.getenv("XDG_STATE_HOME");
        Path base = state != null && !state.isBlank() ? Path.of(state)
            : Path.of(System.getProperty("user.home"), ".local", "state");
        return base.resolve("ghidra-mcp").resolve("checkpoints");
    }
}
