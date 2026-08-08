package com.migration.scan.pass2;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Pass 2 (README "any other dependency files" gap). Complements
 * JarInventoryScanner (Pass 3, physical WEB-INF/lib jars) for projects that
 * declare dependencies through a build tool instead of - or in addition to -
 * committing jars to disk: Maven (pom.xml), Gradle (build.gradle/
 * build.gradle.kts), Ant+Ivy (build.xml/ivy.xml). A jar-file scan alone
 * misses these entirely, and the build file is exactly where "which DB
 * driver/ORM/mapper does this project pull in" is declared for such projects.
 *
 * Regex-on-known-coordinates, not a build-tool-specific parser: the same
 * "deterministic pattern table" shape as every other pass in this tool.
 */
public final class BuildDependencyScanner {

    private static final Map<Pattern, String> DEPENDENCY_PATTERNS = new LinkedHashMap<>();
    static {
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)ojdbc\\d*"), "Oracle JDBC driver (must be replaced)");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)com\\.oracle\\.database"), "Oracle JDBC driver (must be replaced)");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)mssql-jdbc"), "Azure SQL / SQL Server JDBC driver (migration target)");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)org\\.hibernate\\b"), "Hibernate ORM");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)org\\.mybatis\\b"), "MyBatis");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)ibatis"), "iBatis 2.x");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)org\\.jooq\\b"), "jOOQ");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)spring-jdbc"), "Spring JDBC");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)spring-orm"), "Spring ORM");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)spring-data-jpa"), "Spring Data JPA");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)(javax|jakarta)\\.persistence"), "JPA API");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)(com\\.zaxxer\\.hikari|hikaricp)"), "HikariCP connection pool");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)commons-dbcp"), "Connection pool config");
        DEPENDENCY_PATTERNS.put(Pattern.compile("(?i)c3p0"), "C3P0 pool config");
    }

    public record DependencyFinding(String buildFile, String location, String matchedText, String classification) {}

    public List<DependencyFinding> scan(Path buildFile) throws IOException {
        if (!Files.isRegularFile(buildFile)) return List.of();
        List<String> lines = Files.readAllLines(buildFile, StandardCharsets.UTF_8);
        return java.util.stream.IntStream.range(0, lines.size())
                .boxed()
                .flatMap(i -> classifyLine(lines.get(i)).stream()
                        .map(c -> new DependencyFinding(
                                buildFile.toString(), "line:" + (i + 1), lines.get(i).trim(), c)))
                .collect(Collectors.toList());
    }

    private List<String> classifyLine(String line) {
        // .distinct(): a single dependency line (e.g. a one-line <dependency>
        // tag with groupId com.oracle.database.jdbc and artifactId ojdbc11)
        // can match more than one pattern that both resolve to the same
        // classification label - without dedup that produced two identical,
        // redundant DependencyFinding entries for one real dependency.
        return DEPENDENCY_PATTERNS.entrySet().stream()
                .filter(e -> {
                    Matcher m = e.getKey().matcher(line);
                    return m.find();
                })
                .map(Map.Entry::getValue)
                .distinct()
                .collect(Collectors.toList());
    }
}
