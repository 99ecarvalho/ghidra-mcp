package com.xebyte.headless;

import com.xebyte.core.McpTool;
import com.xebyte.core.McpToolGroup;
import com.xebyte.core.Param;
import com.xebyte.core.ParamSource;
import com.xebyte.core.Response;

import java.util.Objects;

/** Explicit lease controls; tokens are never cached by the transport. */
@McpToolGroup(value = "headless", description = "Headless process write-batch leases")
public final class WriteBatchService {
    private final WriteBatchManager manager;

    public WriteBatchService(WriteBatchManager manager) {
        this.manager = Objects.requireNonNull(manager);
    }

    @McpTool(path = "/begin_write_batch", method = "POST", category = "headless",
        description = "Acquire this MCP process's write lease. owner is a diagnostic label, not an identity. "
            + "Use recover=true to explicitly adopt pending local work without changing it. "
            + "Send the returned secret write_token in X-Ghidra-Write-Token on mutations.")
    public Response beginWriteBatch(
            @Param(value = "owner", source = ParamSource.BODY,
                description = "Non-empty diagnostic owner label") String owner,
            @Param(value = "ttl_seconds", source = ParamSource.BODY, defaultValue = "300",
                description = "Inactivity TTL in seconds, from 1 through 300") int ttlSeconds,
            @Param(value = "recover", source = ParamSource.BODY, defaultValue = "false",
                description = "Explicitly adopt existing checkouts, dirty programs or recovery data") boolean recover) {
        return Response.ok(manager.begin(owner, ttlSeconds, recover));
    }

    @McpTool(path = "/renew_write_batch", method = "POST", category = "headless",
        description = "Set a live write token's inactivity TTL to 1..300 seconds from its last completed "
            + "protected work. Renewal alone is not progress and cannot keep an idle lease alive. "
            + "Long native work is not interrupted; yield_requested asks for a coherent-group handoff.")
    public Response renewWriteBatch(
            @Param(value = "write_token", source = ParamSource.BODY,
                description = "Secret capability returned by begin_write_batch") String writeToken,
            @Param(value = "ttl_seconds", source = ParamSource.BODY, defaultValue = "300",
                description = "Inactivity TTL from last real progress, from 1 through 300") int ttlSeconds) {
        return Response.ok(manager.renew(writeToken, ttlSeconds));
    }

    @McpTool(path = "/end_write_batch", method = "POST", category = "headless",
        description = "Release only the local write lease and report pending work. Does not save, check in, "
            + "undo or terminate native checkouts. Refuses while a mutation is active.")
    public Response endWriteBatch(
            @Param(value = "write_token", source = ParamSource.BODY,
                description = "Secret capability returned by begin_write_batch") String writeToken) {
        return Response.ok(manager.end(writeToken));
    }

    @McpTool(path = "/get_write_batch_status", method = "GET", category = "headless",
        description = "Inspect inactivity lease, active native work, live waiting owners and cooperative "
            + "yield_requested after 1800 seconds held. Tokens are secret; owner labels are diagnostic. "
            + "Never terminates a native checkout or transaction on a timer.")
    public Response getWriteBatchStatus() {
        return Response.ok(manager.status());
    }
}
