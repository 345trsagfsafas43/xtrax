package xtrax.dumpagent;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.instrument.IllegalClassFormatException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Runtime class-dump agent: writes the bytecode of every class loaded in the
 * target JVM (including classes defined at runtime) to a directory tree,
 * without modifying any class bytes. Never throws into the target.
 *
 * Agent argument: outputDir (absolute path).
 */
public final class XtraxDumpAgent {

    private static final Set<String> WRITTEN =
            Collections.synchronizedSet(new HashSet<String>());
    private static Path outDir;
    private static boolean installed;

    private XtraxDumpAgent() {
    }

    public static void premain(String args, Instrumentation inst) {
        install(args, inst);
    }

    public static void agentmain(String args, Instrumentation inst) {
        install(args, inst);
    }

    private static synchronized void install(String args, Instrumentation inst) {
        try {
            if (installed || inst == null) {
                return;
            }
            installed = true;
            String dir = (args == null || args.trim().isEmpty()) ? "." : args.trim();
            outDir = Paths.get(dir).toAbsolutePath().normalize();
            try {
                Files.createDirectories(outDir);
            } catch (Throwable ignored) {
                // Writes below are individually guarded; keep going.
            }

            ClassFileTransformer transformer = new ClassFileTransformer() {
                @Override
                public byte[] transform(ClassLoader loader, String className,
                        Class<?> classBeingRedefined, ProtectionDomain protectionDomain,
                        byte[] classfileBuffer) throws IllegalClassFormatException {
                    try {
                        dump(className, classfileBuffer);
                    } catch (Throwable ignored) {
                        // The agent must never break the target.
                    }
                    return null;
                }
            };
            inst.addTransformer(transformer, true);

            // Classes loaded before this agent attached never passed through
            // the transformer; retransform them so they dump too.
            try {
                Class<?>[] loaded = inst.getAllLoadedClasses();
                List<Class<?>> targets = new ArrayList<Class<?>>();
                for (Class<?> clazz : loaded) {
                    if (clazz == null || clazz.isArray() || clazz.isPrimitive()) {
                        continue;
                    }
                    if (clazz == XtraxDumpAgent.class) {
                        continue;
                    }
                    targets.add(clazz);
                }
                try {
                    inst.retransformClasses(
                            targets.toArray(new Class<?>[targets.size()]));
                } catch (Throwable batchFailure) {
                    for (Class<?> clazz : targets) {
                        try {
                            inst.retransformClasses(clazz);
                        } catch (Throwable ignored) {
                            // Skip classes that cannot be retransformed.
                        }
                    }
                }
            } catch (Throwable ignored) {
                // Retransform support is best-effort.
            }

            System.err.println("xtrax-dump: installed, writing to " + outDir);
        } catch (Throwable ignored) {
            // The agent must never break the target.
        }
    }

    private static void dump(String className, byte[] classfileBuffer) {
        if (className == null || classfileBuffer == null || outDir == null) {
            return;
        }
        String sanitized = sanitize(className);
        if (sanitized.isEmpty()) {
            return;
        }
        synchronized (WRITTEN) {
            if (!WRITTEN.add(sanitized)) {
                return;
            }
        }
        try {
            Path target = outDir.resolve(sanitized + ".class").normalize();
            if (!target.startsWith(outDir)) {
                return;
            }
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.write(target, classfileBuffer);
        } catch (Throwable ignored) {
            // Best-effort write; never propagate into the target.
        }
    }

    private static String sanitize(String className) {
        String name = className;
        while (name.startsWith("/")) {
            name = name.substring(1);
        }
        StringBuilder out = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '-'
                    || c == '_' || c == '$';
            out.append(ok ? c : '_');
        }
        // Neutralize dot segments so a crafted name cannot escape outDir.
        String[] segments = out.toString().split("/", -1);
        StringBuilder joined = new StringBuilder();
        for (int i = 0; i < segments.length; i++) {
            String segment = segments[i];
            if (segment.equals("..") || segment.equals(".")) {
                segment = "_";
            }
            if (segment.isEmpty()) {
                continue;
            }
            if (joined.length() > 0) {
                joined.append('/');
            }
            joined.append(segment);
        }
        return joined.toString();
    }
}
