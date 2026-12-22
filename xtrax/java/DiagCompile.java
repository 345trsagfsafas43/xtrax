import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Batch javac driver that reports every diagnostic with the full source path
 * and the raw compiler key. javac's -XDrawDiagnostics prints only the simple
 * file name, which is ambiguous when two classes in different packages share
 * a name, and the default formatter loses the key.
 *
 * Usage: java DiagCompile <argfile> <outdir> <classpath>
 * Output: one tab-separated line per diagnostic:
 *   KIND \t path \t line \t col \t code \t message
 */
public final class DiagCompile {
    private DiagCompile() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: DiagCompile <argfile> <outdir> <classpath>");
            System.exit(2);
        }
        File argfile = new File(args[0]);
        String outdir = args[1];
        String classpath = args[2];

        List<File> files = new ArrayList<File>();
        BufferedReader reader = new BufferedReader(
            new InputStreamReader(new FileInputStream(argfile), StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("-")) {
                    continue;
                }
                if (line.startsWith("\"") && line.endsWith("\"") && line.length() >= 2) {
                    line = line.substring(1, line.length() - 1);
                }
                files.add(new File(line.replace('/', File.separatorChar)));
            }
        } finally {
            reader.close();
        }

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            System.err.println("DiagCompile: no system java compiler in this runtime");
            System.exit(3);
        }

        DiagnosticCollector<JavaFileObject> collector = new DiagnosticCollector<JavaFileObject>();
        StandardJavaFileManager manager = compiler.getStandardFileManager(
            collector, Locale.ROOT, StandardCharsets.UTF_8);
        Iterable<? extends JavaFileObject> units = manager.getJavaFileObjectsFromFiles(files);
        List<String> options = Arrays.asList(
            "-proc:none",
            "-nowarn",
            "-encoding", "UTF-8",
            "-Xmaxerrs", "100000",
            "-Xmaxwarns", "1000",
            "-d", outdir,
            "-classpath", classpath
        );

        boolean ok;
        try {
            JavaCompiler.CompilationTask task = compiler.getTask(
                null, manager, collector, options, null, units);
            ok = task.call().booleanValue();
        } finally {
            manager.close();
        }

        PrintStream out = new PrintStream(
            new FileOutputStream(FileDescriptor.out), true, "UTF-8");
        for (Diagnostic<? extends JavaFileObject> diag : collector.getDiagnostics()) {
            String name = diag.getSource() == null ? "" : diag.getSource().getName();
            String message = diag.getMessage(Locale.ROOT)
                .replace('\r', ' ')
                .replace('\n', ' ');
            out.println(
                diag.getKind().name()
                    + "\t" + name
                    + "\t" + diag.getLineNumber()
                    + "\t" + diag.getColumnNumber()
                    + "\t" + diag.getCode()
                    + "\t" + message);
        }
        out.flush();
        System.exit(ok ? 0 : 1);
    }
}
