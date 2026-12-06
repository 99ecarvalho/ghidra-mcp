package com.xebyte.headless;

import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.program.model.listing.Program;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Refuses edits to a versioned Program of a server-bound project unless this project owns an
 * exclusive checkout of it. Ghidra itself accepts such edits in memory, but they can never be
 * published: checkout refuses unsaved changes and check-in refuses a missing checkout.
 *
 * <p>The decision is made before any transaction is opened and never changes project state, so
 * existing unsaved work, checkpoints and checkouts stay exactly as they were. Private and
 * transient Programs (imports, analysis scratch) are never versioned and are never refused.
 */
public final class CheckoutGuard {
    /** Why an edit was refused. {@link #toResult()} is the HTTP response body. */
    public static final class Violation {
        private final String code;
        private final String reason;
        private final String program;
        private final String path;
        private final boolean dirty;
        private final String message;
        private final int status;

        Violation(String code, String reason, String program, String path, boolean dirty, String message) {
            this(409, code, reason, program, path, dirty, message);
        }

        Violation(int status, String code, String reason, String program, String path, boolean dirty,
                String message) {
            this.status = status;
            this.code = code;
            this.reason = reason;
            this.program = program;
            this.path = path;
            this.dirty = dirty;
            this.message = message;
        }

        public String code() { return code; }
        /** HTTP status of the refusal: 409 for a checkout problem, 400 for a selector that names no open Program. */
        public int status() { return status; }
        public String reason() { return reason; }
        public String message() { return message; }

        public Map<String, Object> toResult() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("success", false);
            out.put("code", code);
            out.put("reason", reason);
            out.put("mutation_applied", false);
            out.put("error", message);
            if (program != null) out.put("program", program);
            if ("program_not_found".equals(code)) out.put("requested_program", program);
            if (path != null) out.put("path", path);
            out.put("has_unsaved_changes", dirty);
            return out;
        }
    }

    /** Thrown by {@link #require} so that code which already resolved a Program cannot open a transaction on it. */
    public static final class Refused extends IllegalStateException {
        private final transient Violation violation;

        Refused(Violation violation) {
            super(violation.message());
            this.violation = violation;
        }

        public Violation violation() { return violation; }
    }

    private final HeadlessProgramProvider provider;

    public CheckoutGuard(HeadlessProgramProvider provider) {
        this.provider = provider;
    }

    /**
     * Admission for one request. {@code target} is the value of the route's own program parameter
     * exactly as its binding reads it (null or empty when absent). {@code dryRunTarget} is non-null
     * only when the request opens the annotation scanner's rolled-back dry-run transaction, which
     * selects a Program by its own rule and edits it just the same.
     *
     * @return null when the request may proceed
     */
    public Violation inspectRequest(String route, String target, String dryRunTarget) {
        if (!WriteBatchPolicy.requiresProgramCheckout(route)) {
            return null;
        }
        boolean bound = serverBound();
        if (bound && WriteBatchPolicy.isGenericScript(route)) {
            return new Violation("script_target_not_isolated", "generic_script", null, null, false,
                "Scripts run with full access to the shared project, so no single target Program can be "
                    + "verified for an exclusive checkout. Nothing was executed. Use the checked-out "
                    + "Program's own MCP tools, or run the script in a local (not server-bound) project.");
        }
        // A selector that names a Program must resolve to it. It is refused here, by name, in every
        // project: the route's own binding could otherwise fall back to the current Program.
        Set<Program> targets = new LinkedHashSet<>();
        Violation unresolved = addTarget(targets, target, WriteBatchPolicy.fallsBackToCurrentProgram(route));
        if (unresolved != null) return unresolved;
        if (dryRunTarget != null) {
            unresolved = addTarget(targets, dryRunTarget, true);
            if (unresolved != null) return unresolved;
        }
        if (!bound) {
            return null;
        }
        for (Program program : targets) {
            Violation violation = inspectProgram(program);
            if (violation != null) return violation;
        }
        return null;
    }

    /** Backstop at the transaction boundary: the Program about to be edited, whatever selected it. */
    public void require(Program program) {
        if (!serverBound()) return;
        Violation violation = inspectProgram(program);
        if (violation != null) throw new Refused(violation);
    }

    /**
     * @return a refusal naming the requested Program when a non-empty selector resolves to no open
     *     Program; null otherwise (an empty selector selects the current Program when the route allows it)
     */
    private Violation addTarget(Set<Program> targets, String name, boolean currentWhenEmpty) {
        if (name == null || name.trim().isEmpty()) {
            if (currentWhenEmpty) {
                Program current = provider.getCurrentProgram();
                if (current != null) targets.add(current);
            }
            return null;
        }
        Program named = provider.getProgram(name);
        if (named == null) {
            return unresolvedSelector(name);
        }
        targets.add(named);
        return null;
    }

    private Violation unresolvedSelector(String name) {
        StringBuilder open = new StringBuilder();
        Program[] all = provider.getAllOpenPrograms();
        if (all != null) {
            for (Program p : all) {
                if (p == null) continue;
                if (open.length() > 0) open.append(", ");
                open.append(p.getName());
            }
        }
        return new Violation(400, "program_not_found", "unresolved_selector", name, null, false,
            "Edit refused before any change: the requested Program '" + name + "' is not open, so nothing "
                + "was modified and no other Program was inspected or edited in its place"
                + (open.length() > 0 ? ". Open Programs: " + open : "")
                + ". Load it with /load_program_from_project (or pass an open Program's name) and retry.");
    }

    private boolean serverBound() {
        Project project = provider.getProject();
        if (project == null) return false;
        try {
            return project.getProjectData().getRepository() != null;
        } catch (RuntimeException unavailable) {
            return true; // cannot prove the project is local-only: keep checking
        }
    }

    /** @return null when the Program is private/transient or this project owns its exclusive checkout */
    public Violation inspectProgram(Program program) {
        if (program == null) return null;
        Project project = provider.getProject();
        if (project == null) return null;
        ProjectData data = project.getProjectData();
        RepositoryAdapter repository = data.getRepository();
        if (repository == null) return null;
        DomainFile opened = program.getDomainFile();
        if (opened == null) return null;
        ProjectLocator locator = opened.getProjectLocator();
        boolean inProject = locator != null && !locator.isTransient() && data.getProjectLocator().equals(locator);
        // A pinned read-only revision is a DomainFileProxy: resolve the project file by identity.
        DomainFile file = inProject ? data.getFile(opened.getPathname()) : null;
        boolean sameFile = file != null && opened.getFileID() != null && opened.getFileID().equals(file.getFileID());
        boolean versioned = (inProject && opened.isVersioned()) || (file != null && file.isVersioned());
        if (!versioned) return null;  // private or transient: nothing to publish
        String name = program.getName();
        String path = file != null ? file.getPathname() : opened.getPathname();
        boolean dirty = false;
        try {
            dirty = program.isChanged() || (file != null && file.isChanged());
            if (!sameFile) {
                return refusal("identity_changed", name, path, dirty,
                    "no longer matches the repository file in this project (removed or replaced). "
                        + "Preserve it with /checkpoint_write_batch, then reload it from the project");
            }
            if (file.isHijacked()) {
                return refusal("hijacked", name, path, dirty,
                    "has a private copy hijacking the repository file. Resolve the hijack with the "
                        + "version-control tools before editing");
            }
            if (!file.isCheckedOut()) {
                return refusal("not_checked_out", name, path, dirty,
                    "is a read-only repository revision without a checkout. Call "
                        + "/server/version_control/checkout with this path first");
            }
            if (!file.isCheckedOutExclusive()) {
                return refusal("not_exclusive", name, path, dirty,
                    "is not checked out exclusively, and policy requires an exclusive checkout. Preserve any "
                        + "unsaved work before changing the checkout");
            }
            ItemCheckoutStatus status = file.getCheckoutStatus();
            String user = repository.getUser() == null ? null : repository.getUser().getName();
            if (status == null || user == null || !user.equals(status.getUser())) {
                return refusal("other_user", name, path, dirty,
                    "is checked out by another repository user, not by this project");
            }
            if (opened.isReadOnly()) {
                return refusal("read_only_revision", name, path, dirty,
                    "is open as a read-only revision although a checkout exists. Reload it with "
                        + "/load_program_from_project so edits can be saved");
            }
            return null;
        } catch (Exception unverifiable) {
            return refusal("unverifiable", name, path, dirty,
                "checkout state could not be verified (" + unverifiable.getClass().getSimpleName()
                    + "); check the repository connection");
        }
    }

    private static Violation refusal(String reason, String program, String path, boolean dirty, String detail) {
        String message = "Edit refused before any change: versioned Program '" + program + "' (" + path + ") "
            + detail + ". Nothing was modified"
            + (dirty ? "; its existing unsaved changes were left untouched and are still preserved by "
                + "/checkpoint_write_batch. Do not discard them" : "")
            + ".";
        return new Violation("checkout_required", reason, program, path, dirty, message);
    }
}
