package com.migration.scan.antwiring;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Generates the Ant test-runner wiring (build.xml fragment + dependency
 * download script) deterministically instead of authoring it fresh on every
 * run. There is zero variability in this output across projects other than
 * the jar list - it is a template-fill operation. This class loads the fixed
 * templates from resources/templates/ant/ and fills the one variable part
 * (missing dependency jars).
 */
public final class AntBuildWiringGenerator {

    private static final Map<String, String> REQUIRED_TEST_JARS = Map.of(
            "junit-4.13.2.jar", "https://repo1.maven.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar",
            "assertj-core-3.24.2.jar", "https://repo1.maven.org/maven2/org/assertj/assertj-core/3.24.2/assertj-core-3.24.2.jar",
            "mssql-jdbc-12.4.2.jre11.jar", "https://repo1.maven.org/maven2/com/microsoft/sqlserver/mssql-jdbc/12.4.2.jre11/mssql-jdbc-12.4.2.jre11.jar"
    );

    public static final class DependencyCheck {
        private final List<String> alreadyPresent;
        private final List<String> missing;

        public DependencyCheck(List<String> alreadyPresent, List<String> missing) {
            this.alreadyPresent = Collections.unmodifiableList(new ArrayList<>(alreadyPresent));
            this.missing = Collections.unmodifiableList(new ArrayList<>(missing));
        }

        public List<String> alreadyPresent() {
            return alreadyPresent;
        }

        public List<String> missing() {
            return missing;
        }
    }

    public DependencyCheck checkDependencies(Path webInfLib) throws IOException {
        Set<String> present = Files.isDirectory(webInfLib)
                ? Files.list(webInfLib).map(p -> p.getFileName().toString()).collect(Collectors.toSet())
                : Set.of();

        List<String> already = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        for (String jar : REQUIRED_TEST_JARS.keySet()) {
            if (present.contains(jar)) already.add(jar);
            else missing.add(jar);
        }
        return new DependencyCheck(already, missing);
    }

    /** Writes download-test-deps.sh for whichever jars are missing. Pure string templating. */
    public void writeDownloadScript(Path outputPath, List<String> missingJars) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("#!/bin/bash\n");
        sb.append("# Downloads missing test jars for Ant migration test suite\n");
        sb.append("# Generated deterministically by legacy-scan-tool - not LLM-authored.\n\n");
        sb.append("TEST_LIB=test/lib\nmkdir -p $TEST_LIB\n\n");
        for (String jar : missingJars) {
            String url = REQUIRED_TEST_JARS.get(jar);
            sb.append("[ ! -f \"$TEST_LIB/").append(jar).append("\" ] && \\\n")
              .append("  curl -L -o $TEST_LIB/").append(jar).append(" \\\n")
              .append("  ").append(url).append("\n\n");
        }
        sb.append("echo \"Test dependencies ready in $TEST_LIB/\"\n");

        Files.createDirectories(outputPath.getParent());
        Files.writeString(outputPath, sb.toString());
        outputPath.toFile().setExecutable(true);
    }

    /**
     * Returns the fixed build.xml fragment to append.
     * Byte-identical every run; the only "generation" is choosing whether
     * to include this at all (build tool == Ant, decided in Pass 1).
     *
     * FIX (post-review): previously resolved the classpath resource URL as
     * a filesystem Path via `.getPath()`. That works when running against
     * loose `target/classes`, but breaks as soon as the resource is packed
     * inside a jar - which is exactly how the README instructs this tool
     * to be run (`mvn package` -> shaded jar -> `java -jar ...`). URL.getPath()
     * on a jar-internal resource returns something like
     * "file:/app.jar!/templates/..." which Path.of() cannot resolve, and
     * this would have failed the first time anyone actually ran the
     * packaged tool. Fixed by reading the resource as a stream via the
     * classloader, which works identically whether the resource is a loose
     * file or packed inside the jar.
     */
    public String buildXmlFragment() throws IOException {
        try (var in = getClass().getClassLoader()
                .getResourceAsStream("templates/ant/migration-targets.xml.template")) {
            if (in == null) {
                throw new IOException("Template not found on classpath: templates/ant/migration-targets.xml.template");
            }
            return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
    }
}
