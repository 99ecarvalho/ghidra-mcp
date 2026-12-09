package com.xebyte.fixtures;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * A real Ghidra Server that disposes a client's repository handle on request, with the server's own
 * code, instead of after two 30 second checks.
 *
 * <p>The server disposes a handle when its client has not entered {@code getEvents} again between two
 * checks ("Not listening (may be sleeping)!"). This fixture marks the handle of the named user as not
 * listening and runs the very {@code checkHandle} the 30 second timer runs, so the log line, the
 * disposal of the handle and of its open buffer files are the server's. Create the file
 * {@code <control>/dispose-<user>} to trigger it; {@code <control>/disposed-<user>} then holds the
 * number of handles that were disposed.
 *
 * <p>{@code <control>/tick-<user>} runs one unmodified {@code checkHandle} over the user's handles, as the
 * server's 30 second timer does (a handle whose client has entered {@code getEvents} since the last check is
 * kept and gets an event, any other is disposed); {@code <control>/ticked-<user>} then holds the number of
 * handles checked. It lets a test run the server's periodic checks at the moment it chooses.
 *
 * <p>Arguments: the control directory, then the arguments of {@code ghidra.server.remote.GhidraServer}.
 * Synthetic disposable servers only.
 */
public class DisposingGhidraServer {
    public static void main(String[] args) throws Exception {
        Path control = Path.of(args[0]);
        Class<?> serverClass = Class.forName("ghidra.server.remote.GhidraServer");
        serverClass.getMethod("main", String[].class).invoke(null, (Object) Arrays.copyOfRange(args, 1, args.length));
        Thread watcher = new Thread(() -> watch(control, serverClass), "dispose-watcher");
        watcher.setDaemon(true);
        watcher.start();
    }

    private static void watch(Path control, Class<?> serverClass) {
        while (true) {
            try (DirectoryStream<Path> requests = Files.newDirectoryStream(control, "dispose-*")) {
                for (Path request : requests) {
                    String user = request.getFileName().toString().substring("dispose-".length());
                    Files.delete(request);
                    int disposed = dispose(serverClass, user);
                    Files.writeString(control.resolve("disposed-" + user), Integer.toString(disposed));
                }
                try (DirectoryStream<Path> ticks = Files.newDirectoryStream(control, "tick-*")) {
                    for (Path request : ticks) {
                        String user = request.getFileName().toString().substring("tick-".length());
                        Files.delete(request);
                        int handles = tick(serverClass, user);
                        Files.writeString(control.resolve("ticked-" + user), Integer.toString(handles));
                    }
                }
                Thread.sleep(50);
            } catch (InterruptedException interrupted) {
                return;
            } catch (IOException | ReflectiveOperationException failure) {
                failure.printStackTrace();
                return;
            }
        }
    }

    /**
     * One run of the server's own 30 second check over the handles of {@code user}, without marking anything:
     * a handle whose client entered {@code getEvents} since the previous check is kept and gets an event, one
     * that did not is disposed.
     */
    private static int tick(Class<?> serverClass, String user) throws ReflectiveOperationException {
        int checked = 0;
        for (Object handle : handlesOf(serverClass, user)) {
            handle.getClass().getMethod("checkHandle").invoke(handle);
            checked++;
        }
        return checked;
    }

    private static List<Object> handlesOf(Class<?> serverClass, String user)
            throws ReflectiveOperationException {
        Object server = field(serverClass, null, "server");
        Object manager = field(serverClass, server, "mgr");
        Map<?, ?> repositories = (Map<?, ?>) field(manager.getClass(), manager, "repositoryMap");
        List<Object> found = new ArrayList<>();
        for (Object repository : new ArrayList<>(repositories.values())) {
            Method getHandles = repository.getClass().getDeclaredMethod("getHandles");
            getHandles.setAccessible(true);
            for (Object handle : (Object[]) getHandles.invoke(repository)) {
                if (user.equals(field(handle.getClass(), handle, "currentUser"))) found.add(handle);
            }
        }
        return found;
    }

    private static int dispose(Class<?> serverClass, String user) throws ReflectiveOperationException {
        int disposed = 0;
        for (Object handle : handlesOf(serverClass, user)) {
            Field active = handle.getClass().getDeclaredField("clientActive");
            active.setAccessible(true);
            active.setBoolean(handle, false);
            handle.getClass().getMethod("checkHandle").invoke(handle);
            disposed++;
        }
        return disposed;
    }

    private static Object field(Class<?> owner, Object instance, String name) throws ReflectiveOperationException {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(instance);
    }
}
